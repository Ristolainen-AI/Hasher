//! Hashes and checksums over bytes and streams, implemented in Rust with no
//! dependencies beyond the standard library.
//!
//! # Quick start
//!
//! [`hash_bytes`] hashes bytes in memory, [`hash_reader`] any
//! [`std::io::Read`], and a [`Hasher`] takes the input in pieces. All three
//! give the same [`Digest`] for the same bytes.
//!
//! ```
//! # #[cfg(feature = "sha256")] {
//! use hasher::{Algorithm, Hasher, hash_bytes, hash_reader};
//!
//! let digest = hash_bytes(Algorithm::Sha256, b"abc").unwrap();
//! assert_eq!(
//!     digest.to_hex(),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//!
//! // A reader: a file, a socket, or here a byte slice.
//! let from_reader = hash_reader(Algorithm::Sha256, &b"abc"[..]).unwrap();
//! assert_eq!(from_reader.as_bytes(), digest.as_bytes());
//!
//! // Incremental updates.
//! let mut hasher = Hasher::new(Algorithm::Sha256);
//! hasher.update(b"a").unwrap();
//! hasher.update(b"bc").unwrap();
//! assert_eq!(hasher.finalize().as_bytes(), digest.as_bytes());
//! # }
//! ```
//!
//! # Features
//!
//! Each algorithm is behind a Cargo feature named after its canonical name,
//! as returned by [`Algorithm::name`]:
//!
//! | Feature | Algorithm |
//! | --- | --- |
//! | `sha256` | [`Algorithm::Sha256`] |
//! | `sha512` | [`Algorithm::Sha512`] |
//! | `md5` | [`Algorithm::Md5`] |
//! | `sha1` | [`Algorithm::Sha1`] |
//! | `crc32` | [`Algorithm::Crc32`] |
//! | `crc32c` | [`Algorithm::Crc32c`] |
//! | `sha384` | [`Algorithm::Sha384`] |
//! | `xxh64` | [`Algorithm::Xxh64`] |
//! | `blake2b-512` | [`Algorithm::Blake2b512`] |
//! | `sha3-256` | [`Algorithm::Sha3_256`] |
//! | `blake3` | [`Algorithm::Blake3`] |
//! | `xxh3-64` | [`Algorithm::Xxh3_64`] |
//! | `xxh3-128` | [`Algorithm::Xxh3_128`] |
//! | `crc64-nvme` | [`Algorithm::Crc64Nvme`] |
//! | `adler32` | [`Algorithm::Adler32`] |
//! | `sha224` | [`Algorithm::Sha224`] |
//! | `sha3-512` | [`Algorithm::Sha3_512`] |
//! | `keccak-256` | [`Algorithm::Keccak256`] |
//! | `siphash-2-4` | [`Algorithm::SipHash24`] |
//! | `shake256` | [`Algorithm::Shake256`] |
//! | `crc32-cksum` | [`Algorithm::Crc32Cksum`] |
//! | `shake128` | [`Algorithm::Shake128`] |
//! | `sha512-256` | [`Algorithm::Sha512_256`] |
//! | `xxh32` | [`Algorithm::Xxh32`] |
//! | `fnv1a-64` | [`Algorithm::Fnv1a64`] |
//! | `fnv1a-32` | [`Algorithm::Fnv1a32`] |
//! | `murmur3-x86-32` | [`Algorithm::Murmur3X86_32`] |
//! | `murmur3-x64-128` | [`Algorithm::Murmur3X64_128`] |
//! | `sm3` | [`Algorithm::Sm3`] |
//! | `ripemd160` | [`Algorithm::Ripemd160`] |
//! | `blake2s-256` | [`Algorithm::Blake2s256`] |
//! | `sha3-384` | [`Algorithm::Sha3_384`] |
//! | `sha3-224` | [`Algorithm::Sha3_224`] |
//! | `md4` | [`Algorithm::Md4`] |
//! | `crc64-xz` | [`Algorithm::Crc64Xz`] |
//! | `whirlpool` | [`Algorithm::Whirlpool`] |
//! | `sum-bsd` | [`Algorithm::SumBsd`] |
//! | `sum-sysv` | [`Algorithm::SumSysv`] |
//! | `crc16-xmodem` | [`Algorithm::Crc16Xmodem`] |
//! | `crc16-modbus` | [`Algorithm::Crc16Modbus`] |
//! | `sha512-224` | [`Algorithm::Sha512_224`] |
//! | `blake2sp-256` | [`Algorithm::Blake2sp256`] |
//! | `murmur2` | [`Algorithm::Murmur2`] |
//! | `cityhash64` | [`Algorithm::CityHash64`] |
//! | `farmhash-fingerprint64` | [`Algorithm::FarmHashFingerprint64`] |
//! | `wyhash` | [`Algorithm::Wyhash`] |
//! | `rapidhash-v3` | [`Algorithm::RapidhashV3`] |
//! | `quickxorhash` | [`Algorithm::QuickXorHash`] |
//! | `kt128` | [`Algorithm::Kt128`] |
//! | `streebog-256` | [`Algorithm::Streebog256`] |
//! | `siphash-1-3` | [`Algorithm::SipHash13`] |
//!
//! The `all` feature enables every algorithm, and `default` enables `all`.
//! Features are additive and none of them adds a dependency. A crate that
//! needs only SHA-256 depends on Hasher like this:
//!
//! ```toml
//! hasher = { package = "hasher-lib", version = "0.4", default-features = false, features = ["sha256"] }
//! ```
//!
//! [`Algorithm::all`] lists the algorithms compiled into the current build.
//! `Algorithm` implements [`Default`] (SHA-256) only when `sha256` is enabled.
//! With no algorithm feature, `Algorithm` has no variants and a [`Hasher`]
//! cannot be constructed.
//!
//! # Parameters
//!
//! Some algorithms take parameters. [`Algorithm::parameters`] lists the
//! [`Parameter`]s an algorithm accepts, and [`Hasher::with_params`] builds a
//! hasher from a [`Params`] set. Four parameters exist: the seed of XXH32,
//! XXH64, XXH3-64, XXH3-128, MurmurHash3 x86_32, MurmurHash3 x64_128,
//! MurmurHash2, CityHash64, wyhash and rapidhash V3, the first seed `seed0`
//! of CityHash64's two-seed form, the key of SipHash-2-4, SipHash-1-3, XXH3-64 and XXH3-128, and the output length of SHAKE256,
//! SHAKE128 and KT128. XXH32, MurmurHash3 and MurmurHash2 take a 32-bit seed and reject
//! a larger one rather than truncating it:
//!
//! ```
//! # #[cfg(feature = "xxh64")] {
//! use hasher::{Algorithm, Hasher, Params};
//!
//! let params = Params::new().seed(0x9E37_79B1_85EB_CA8D);
//! let mut hasher = Hasher::with_params(Algorithm::Xxh64, &params).unwrap();
//! hasher.update(b"abc").unwrap();
//! assert_eq!(hasher.finalize().to_hex(), "7e49c9d7e85a4ab6");
//! # }
//! ```
//!
//! A key is a secret: [`Params`] does not print it in its `Debug` output and
//! compares it without an early exit. SipHash-2-4 and SipHash-1-3 take a
//! 16-byte key and use the all-zero key when none is set; with that default
//! their output is a checksum anyone can compute, not a message
//! authentication code. XXH3-64 and XXH3-128 take a key of 136 to 4,096
//! bytes as a custom secret in place of the default secret, with no default
//! and not together with a seed.
//!
//! ```
//! # #[cfg(feature = "siphash-2-4")] {
//! use hasher::{Algorithm, Hasher, Params};
//!
//! let key: Vec<u8> = (0..16).collect();
//! let params = Params::new().key(&key);
//! let hasher = Hasher::with_params(Algorithm::SipHash24, &params).unwrap();
//! // The reference implementation's vector for the empty message.
//! assert_eq!(hasher.finalize().to_hex(), "310e0edd47db6f72");
//! # }
//! ```
//!
//! SHAKE256, SHAKE128 and KT128 are extendable-output functions: the output
//! length in bytes is a parameter, from 1 to 65,536, and is 64 bytes for
//! SHAKE256 and 32 bytes for SHAKE128 and KT128 when none is set.
//!
//! ```
//! # #[cfg(feature = "shake256")] {
//! use hasher::{Algorithm, Hasher, Params};
//!
//! let params = Params::new().output_length(32);
//! let hasher = Hasher::with_params(Algorithm::Shake256, &params).unwrap();
//! // The FIPS 202 value of SHAKE256 for the empty message, 256 bits.
//! assert_eq!(
//!     hasher.finalize().to_hex(),
//!     "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
//! );
//! # }
//! ```
//!
//! # Accelerated back ends
//!
//! The `simd` feature, off by default and not part of `all`, compiles in back
//! ends that use CPU-specific instructions. On AArch64 they are SHA-256,
//! SHA-224 and SHA-1 with the ARMv8 SHA-2 instructions, CRC-32 and CRC-32C
//! with the CRC32 instructions, SHA-512, SHA-384, SHA-512/256 and SHA-512/224
//! with the ARMv8.2 SHA-512 instructions, CRC-64/NVME and CRC-64/XZ with the
//! PMULL carry-less multiply, BLAKE3 with NEON, four chunks at a time, and
//! XXH3-64 and XXH3-128 with NEON for inputs longer than 240 bytes
//! (not with a custom secret, which always runs the portable code). On
//! x86-64 they are CRC-32, CRC-64/NVME and CRC-64/XZ with the PCLMULQDQ
//! carry-less multiply, CRC-32C with the SSE4.2 CRC32 instruction, and BLAKE3,
//! XXH3-64 and XXH3-128 with SSE2. Other
//! architectures, 32-bit x86 included, have none. A compiled-in back
//! end runs only when it is requested with [`Execution::simd`] through
//! [`Hasher::with_execution`] and the CPU supports it; otherwise the portable
//! code runs. The digest is the same either way. [`Algorithm::accelerated`]
//! tells whether a back end would be used, and [`simd_compiled`] whether the
//! feature is on.
//!
//! Without `simd` the crate forbids `unsafe` code. With it, `unsafe` is
//! denied everywhere except in the back-end modules, where each block carries
//! a written safety justification.
#![cfg_attr(not(feature = "simd"), forbid(unsafe_code))]
#![cfg_attr(feature = "simd", deny(unsafe_code))]
#![cfg_attr(docsrs, feature(doc_cfg))]
// With no algorithm feature, `Algorithm` and therefore `Hasher` are uninhabited, so
// everything after `Hasher::new` is unreachable. Keep this list in step with `all`.
#![cfg_attr(
    not(any(
        feature = "sha256",
        feature = "sha512",
        feature = "md5",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha384",
        feature = "xxh64",
        feature = "blake2b-512",
        feature = "sha3-256",
        feature = "blake3",
        feature = "xxh3-64",
        feature = "xxh3-128",
        feature = "crc64-nvme",
        feature = "adler32",
        feature = "sha224",
        feature = "sha3-512",
        feature = "keccak-256",
        feature = "siphash-2-4",
        feature = "shake256",
        feature = "crc32-cksum",
        feature = "shake128",
        feature = "sha512-256",
        feature = "xxh32",
        feature = "fnv1a-64",
        feature = "fnv1a-32",
        feature = "murmur3-x86-32",
        feature = "murmur3-x64-128",
        feature = "sm3",
        feature = "ripemd160",
        feature = "blake2s-256",
        feature = "sha3-384",
        feature = "sha3-224",
        feature = "md4",
        feature = "crc64-xz",
        feature = "whirlpool",
        feature = "sum-bsd",
        feature = "sum-sysv",
        feature = "crc16-xmodem",
        feature = "crc16-modbus",
        feature = "sha512-224",
        feature = "blake2sp-256",
        feature = "murmur2",
        feature = "cityhash64",
        feature = "farmhash-fingerprint64",
        feature = "wyhash",
        feature = "rapidhash-v3",
        feature = "quickxorhash",
        feature = "kt128",
        feature = "streebog-256",
        feature = "siphash-1-3",
    )),
    allow(unreachable_code, unused_mut, unused_variables)
)]

use std::{fmt, io};

// The accelerated back ends build vectors from little-endian values and
// reinterpret lanes; none has been written for or run on big-endian AArch64.
#[cfg(all(feature = "simd", target_arch = "aarch64", target_endian = "big"))]
compile_error!("the `simd` feature of `hasher` does not support big-endian AArch64");

/// Bytes of the stack buffer `Hasher::digest_reader` starts with. An input of
/// at most this many bytes is read through it alone, with no heap allocation.
const STACK_READ_BUFFER_SIZE: usize = 32 * 1024;

/// Bytes of the heap buffer `Hasher::digest_reader` switches to once it has
/// consumed more than `STACK_READ_BUFFER_SIZE` bytes.
///
/// Chosen with `scripts/bench.py`; see `docs/benchmarks.md`. Larger buffers
/// gained less than the run-to-run noise.
const READ_BUFFER_SIZE: usize = 256 * 1024;

/// The shortest stream `Hasher::digest_reader_parallel` hashes on worker
/// threads, so short inputs never pay for threads. For most states it is a
/// minimum input length: past the first stack buffer the bytes up to it are
/// buffered unhashed, hashed on the calling thread if the stream ends first,
/// and otherwise split across the workers with the rest. For a CRC with its
/// accelerated back end selected it stays a sequential prefix, hashed as it
/// arrives, because buffering lost there (`Hasher::buffers_prefix`). Chosen
/// on AArch64 (`docs/benchmarks.md`, "Parallel threshold and segment size on
/// AArch64" and "Buffering the threshold"); x86-64 is not measured.
const PARALLEL_THRESHOLD: u64 = 1024 * 1024;

/// Bytes of one segment that `Hasher::digest_reader_parallel` hands to a
/// worker. A power of two and a multiple of the BLAKE3 chunk length, so every
/// segment is one aligned BLAKE3 subtree. Measured and kept on AArch64
/// (`docs/benchmarks.md`, "Parallel threshold and segment size on AArch64");
/// x86-64 is not measured.
const PARALLEL_SEGMENT_SIZE: usize = 256 * 1024;

/// The most worker threads `Hasher::digest_reader_parallel` spawns, whatever
/// `max_threads` asks for, so a huge value cannot exhaust threads or memory.
const MAX_PARALLEL_THREADS: usize = 64;

#[cfg(feature = "adler32")]
mod adler32;
// The BLAKE2 message schedule; every BLAKE2 variant joins this list.
#[cfg(any(
    feature = "blake2b-512",
    feature = "blake2s-256",
    feature = "blake2sp-256"
))]
mod blake2;
#[cfg(feature = "blake2b-512")]
mod blake2b;
// BLAKE2s, whose compression function and parameter block BLAKE2sp shares.
#[cfg(any(feature = "blake2s-256", feature = "blake2sp-256"))]
mod blake2s;
#[cfg(feature = "blake2sp-256")]
mod blake2sp;
#[cfg(feature = "blake3")]
mod blake3;
// The whole-input buffer of the algorithms that cannot stream; every such
// algorithm joins this list.
#[cfg(any(feature = "murmur2", feature = "cityhash64"))]
mod buffered;
// The helpers CityHash64 and FarmHash Fingerprint64 share.
#[cfg(any(feature = "cityhash64", feature = "farmhash-fingerprint64"))]
mod city;
#[cfg(feature = "cityhash64")]
mod cityhash64;
#[cfg(any(
    feature = "crc32",
    feature = "crc32c",
    feature = "crc64-nvme",
    feature = "crc32-cksum",
    feature = "crc64-xz",
    feature = "crc16-xmodem",
    feature = "crc16-modbus"
))]
mod crc;
#[cfg(feature = "crc16-modbus")]
mod crc16_modbus;
#[cfg(feature = "crc16-xmodem")]
mod crc16_xmodem;
#[cfg(feature = "crc32")]
mod crc32;
#[cfg(feature = "crc32-cksum")]
mod crc32_cksum;
#[cfg(feature = "crc32c")]
mod crc32c;
#[cfg(feature = "crc64-nvme")]
mod crc64_nvme;
#[cfg(feature = "crc64-xz")]
mod crc64_xz;
// FNV-1a; every FNV-1a width joins this list.
#[cfg(feature = "farmhash-fingerprint64")]
mod farmhash;
#[cfg(any(feature = "fnv1a-64", feature = "fnv1a-32"))]
mod fnv;
// The Keccak-f[1600] permutation and sponge; every Keccak-based algorithm joins this list.
#[cfg(any(
    feature = "sha3-256",
    feature = "sha3-512",
    feature = "sha3-384",
    feature = "sha3-224",
    feature = "keccak-256",
    feature = "shake256",
    feature = "shake128",
    feature = "kt128"
))]
mod keccak;
#[cfg(feature = "keccak-256")]
mod keccak256;
// KT128, the KangarooTwelve tree over TurboSHAKE128.
#[cfg(feature = "kt128")]
mod kt128;
// The SHA-512 initial hash value, which is also the BLAKE2b IV.
#[cfg(any(feature = "sha512", feature = "blake2b-512"))]
mod iv64;
// The SHA-256 initial hash value, which is also the BLAKE2s and BLAKE3 IV.
#[cfg(any(
    feature = "sha256",
    feature = "blake2s-256",
    feature = "blake3",
    feature = "blake2sp-256"
))]
mod iv32;
#[cfg(feature = "md4")]
mod md4;
#[cfg(feature = "md5")]
mod md5;
#[cfg(feature = "murmur2")]
mod murmur2;
// MurmurHash3; every MurmurHash3 variant joins this list.
#[cfg(any(feature = "murmur3-x86-32", feature = "murmur3-x64-128"))]
mod murmur3;
#[cfg(feature = "ripemd160")]
mod ripemd160;
#[cfg(feature = "sha1")]
mod sha1;
#[cfg(feature = "sha224")]
mod sha224;
// SHA-256, whose compression function and padding SHA-224 shares.
#[cfg(any(feature = "sha256", feature = "sha224"))]
mod sha256;
// The engine that hashes one stream on several threads; the algorithms that
// can split their input join this list.
#[cfg(any(
    feature = "blake3",
    feature = "crc32",
    feature = "crc32c",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "crc32-cksum",
    feature = "crc64-xz"
))]
mod segment;
#[cfg(any(
    feature = "sha3-256",
    feature = "sha3-512",
    feature = "sha3-384",
    feature = "sha3-224"
))]
mod sha3;
#[cfg(feature = "sha384")]
mod sha384;
// SHA-512, whose compression function and padding SHA-384, SHA-512/256 and
// SHA-512/224 share.
#[cfg(any(
    feature = "sha512",
    feature = "sha384",
    feature = "sha512-256",
    feature = "sha512-224"
))]
mod sha512;
#[cfg(feature = "sha512-224")]
mod sha512_224;
#[cfg(feature = "sha512-256")]
mod sha512_256;
// The SHAKE extendable-output functions.
#[cfg(any(feature = "shake256", feature = "shake128"))]
mod shake;
// SipHash with the round counts as constants: SipHash-2-4 and SipHash-1-3.
#[cfg(any(feature = "siphash-2-4", feature = "siphash-1-3"))]
mod siphash;
#[cfg(feature = "sm3")]
mod sm3;
// Streebog (GOST R 34.11-2012); Streebog-512 would join this gate.
#[cfg(feature = "streebog-256")]
mod streebog;
#[cfg(feature = "sum-bsd")]
mod sum_bsd;
#[cfg(feature = "sum-sysv")]
mod sum_sysv;
// The accelerated back ends; the only modules that may contain `unsafe`.
#[cfg(feature = "simd")]
mod simd;
// Code shared by the XXH3 widths.
#[cfg(feature = "quickxorhash")]
mod quickxorhash;
#[cfg(feature = "rapidhash-v3")]
mod rapidhash;
#[cfg(feature = "whirlpool")]
mod whirlpool;
#[cfg(feature = "wyhash")]
mod wyhash;
#[cfg(any(feature = "xxh3-64", feature = "xxh3-128"))]
mod xxh3;
#[cfg(feature = "xxh32")]
mod xxh32;
#[cfg(feature = "xxh64")]
mod xxh64;

/// Algorithms supported by this version of Hasher.
///
/// Each variant exists only when its Cargo feature is enabled; see the crate-level
/// documentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Algorithm {
    /// SHA-256 (FIPS 180-4), the default algorithm.
    #[cfg(feature = "sha256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha256")))]
    Sha256,
    /// SHA-512 (FIPS 180-4).
    #[cfg(feature = "sha512")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha512")))]
    Sha512,
    /// MD5 (RFC 1321). Broken as a cryptographic hash; for matching existing checksums.
    #[cfg(feature = "md5")]
    #[cfg_attr(docsrs, doc(cfg(feature = "md5")))]
    Md5,
    /// SHA-1 (FIPS 180-4). Broken as a cryptographic hash; for matching existing checksums.
    #[cfg(feature = "sha1")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha1")))]
    Sha1,
    /// CRC-32 (ITU-T V.42), the checksum of gzip and zip.
    #[cfg(feature = "crc32")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc32")))]
    Crc32,
    /// CRC-32C (Castagnoli, CRC-32/ISCSI), distinct from the gzip CRC-32 polynomial.
    #[cfg(feature = "crc32c")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc32c")))]
    Crc32c,
    /// SHA-384 (FIPS 180-4 section 6.5): SHA-512 with its own initial value, truncated to 48 bytes.
    #[cfg(feature = "sha384")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha384")))]
    Sha384,
    /// XXH64 (xxHash 64-bit), as an 8-byte big-endian value. Not cryptographic.
    ///
    /// Takes [`Parameter::Seed`], any `u64`; the default seed is 0.
    #[cfg(feature = "xxh64")]
    #[cfg_attr(docsrs, doc(cfg(feature = "xxh64")))]
    Xxh64,
    /// BLAKE2b-512 (RFC 7693): unkeyed BLAKE2b with a 64-byte digest.
    #[cfg(feature = "blake2b-512")]
    #[cfg_attr(docsrs, doc(cfg(feature = "blake2b-512")))]
    Blake2b512,
    /// SHA3-256 (FIPS 202 section 6.1): the Keccak sponge with a 512-bit capacity and a 32-byte digest.
    #[cfg(feature = "sha3-256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha3-256")))]
    Sha3_256,
    /// BLAKE3 in its default (unkeyed) hash mode with a 32-byte digest.
    #[cfg(feature = "blake3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "blake3")))]
    Blake3,
    /// XXH3-64 (64-bit XXH3) with the default secret, as an 8-byte big-endian
    /// value. Not cryptographic.
    ///
    /// Takes [`Parameter::Seed`], any `u64`; the default seed is 0. Takes
    /// [`Parameter::Key`] instead, a custom secret of 136 to 4,096 bytes used
    /// in place of the default secret; not both
    /// ([`ParamError::ExclusiveParameters`]).
    #[cfg(feature = "xxh3-64")]
    #[cfg_attr(docsrs, doc(cfg(feature = "xxh3-64")))]
    Xxh3_64,
    /// XXH3-128 (128-bit XXH3) with the default secret, as 16 bytes: the high
    /// 64 bits then the low 64 bits, each big-endian. Not cryptographic.
    ///
    /// Takes [`Parameter::Seed`], any `u64`; the default seed is 0. Takes
    /// [`Parameter::Key`] instead, a custom secret of 136 to 4,096 bytes used
    /// in place of the default secret; not both
    /// ([`ParamError::ExclusiveParameters`]).
    #[cfg(feature = "xxh3-128")]
    #[cfg_attr(docsrs, doc(cfg(feature = "xxh3-128")))]
    Xxh3_128,
    /// CRC-64/NVME, the NVMe 64-bit guard CRC and the Amazon S3 `CRC64NVME`
    /// checksum, as an 8-byte big-endian value. Not cryptographic.
    #[cfg(feature = "crc64-nvme")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc64-nvme")))]
    Crc64Nvme,
    /// Adler-32 (RFC 1950), the zlib stream checksum, as a 4-byte big-endian
    /// value. Not cryptographic.
    #[cfg(feature = "adler32")]
    #[cfg_attr(docsrs, doc(cfg(feature = "adler32")))]
    Adler32,
    /// SHA-224 (FIPS 180-4 section 6.3): SHA-256 with its own initial value, truncated to 28 bytes.
    #[cfg(feature = "sha224")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha224")))]
    Sha224,
    /// SHA3-512 (FIPS 202 section 6.1): the Keccak sponge with a 1024-bit capacity and a 64-byte digest.
    #[cfg(feature = "sha3-512")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha3-512")))]
    Sha3_512,
    /// Keccak-256, the original Keccak submission with r = 1088 and c = 512 and its
    /// multi-rate padding without the SHA-3 domain bits, as in Ethereum's `keccak256`.
    /// It is not SHA3-256.
    #[cfg(feature = "keccak-256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "keccak-256")))]
    Keccak256,
    /// SipHash-2-4 (Aumasson and Bernstein, 2012), the keyed pseudorandom
    /// function with two compression and four finalization rounds and a
    /// 64-bit result.
    ///
    /// The digest is the 8 bytes of the result in **little-endian** order, as
    /// the reference implementation writes them and its test vectors list
    /// them; unlike XXH64 and the CRCs, it is not big-endian.
    ///
    /// Takes [`Parameter::Key`], exactly 16 bytes. The default is the
    /// all-zero key, with which the output is a checksum, not a MAC.
    #[cfg(feature = "siphash-2-4")]
    #[cfg_attr(docsrs, doc(cfg(feature = "siphash-2-4")))]
    SipHash24,
    /// SHAKE256 (FIPS 202 section 6.2), the extendable-output function with a
    /// 512-bit capacity: the Keccak sponge with the domain bits `1111`,
    /// squeezed to any length.
    ///
    /// Takes [`Parameter::OutputLength`], 1 to 65,536 bytes. The default is
    /// 64 bytes (512 bits), twice the 256-bit security strength, so the
    /// default output has full collision resistance. A shorter output is a
    /// prefix of a longer one for the same input.
    #[cfg(feature = "shake256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "shake256")))]
    Shake256,
    /// The checksum the POSIX `cksum` utility prints with no options: the CRC
    /// with polynomial 0x04C11DB7, most significant bit first from a zero
    /// register, over the input followed by its length in bytes (in the
    /// fewest octets that hold it, least significant first), complemented.
    /// Not cryptographic.
    ///
    /// The digest is the 32-bit value as 4 big-endian bytes, so it prints as
    /// 8 hex digits; `cksum` prints the same value in decimal, followed by
    /// the byte count. This is not CRC-32 (IEEE), which is reflected and
    /// starts from all ones, nor the catalogue's CRC-32/CKSUM check value,
    /// which leaves out the length.
    #[cfg(feature = "crc32-cksum")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc32-cksum")))]
    Crc32Cksum,
    /// SHAKE128 (FIPS 202 section 6.2), the extendable-output function with a
    /// 256-bit capacity: the Keccak sponge with the domain bits `1111`,
    /// squeezed to any length.
    ///
    /// Takes [`Parameter::OutputLength`], 1 to 65,536 bytes. The default is
    /// 32 bytes (256 bits), twice the 128-bit security strength, so the
    /// default output has full collision resistance. A shorter output is a
    /// prefix of a longer one for the same input.
    #[cfg(feature = "shake128")]
    #[cfg_attr(docsrs, doc(cfg(feature = "shake128")))]
    Shake128,
    /// SHA-512/256 (FIPS 180-4 section 6.7): SHA-512 with its own initial
    /// value, truncated to 32 bytes. Not the first 32 bytes of SHA-512, whose
    /// initial value differs.
    #[cfg(feature = "sha512-256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha512-256")))]
    Sha512_256,
    /// XXH32 (xxHash 32-bit), as a 4-byte big-endian value. Not cryptographic.
    ///
    /// Takes [`Parameter::Seed`], at most `u32::MAX`; the default seed is 0.
    /// It is not the low half of XXH64.
    #[cfg(feature = "xxh32")]
    #[cfg_attr(docsrs, doc(cfg(feature = "xxh32")))]
    Xxh32,
    /// FNV-1a 64 (RFC 9923), as an 8-byte big-endian value. Not
    /// cryptographic.
    ///
    /// The digest is the hash as a big-endian integer, the hex RFC 9923
    /// prints its test values in, not the little-endian byte vector of its
    /// section 2.3. Takes no parameter; the offset basis is the standard one.
    #[cfg(feature = "fnv1a-64")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fnv1a-64")))]
    Fnv1a64,
    /// FNV-1a 32 (RFC 9923), as a 4-byte big-endian value. Not
    /// cryptographic.
    ///
    /// The same steps as FNV-1a 64 with the 32-bit prime and offset basis;
    /// it is not the low half of FNV-1a 64. The digest is the hash as a
    /// big-endian integer, as for FNV-1a 64. Takes no parameter.
    #[cfg(feature = "fnv1a-32")]
    #[cfg_attr(docsrs, doc(cfg(feature = "fnv1a-32")))]
    Fnv1a32,
    /// MurmurHash3 x86_32, the 32-bit `MurmurHash3_x86_32` of Austin
    /// Appleby's reference implementation, as 4 little-endian bytes. Not
    /// cryptographic.
    ///
    /// The digest is the bytes the reference writes to its output on a
    /// little-endian machine, so its hex is the byte reverse of the 32-bit
    /// value usually quoted: the value `0x248bfa47` of `hello` is the digest
    /// `47fa8b24`. Takes [`Parameter::Seed`], at most `u32::MAX`; the default
    /// seed is 0.
    #[cfg(feature = "murmur3-x86-32")]
    #[cfg_attr(docsrs, doc(cfg(feature = "murmur3-x86-32")))]
    Murmur3X86_32,
    /// MurmurHash3 x64_128, the 128-bit `MurmurHash3_x64_128` of Austin
    /// Appleby's reference implementation, as 16 bytes: `h1` then `h2`, each
    /// little-endian. Not cryptographic.
    ///
    /// The digest is the bytes the reference writes to its output on a
    /// little-endian machine. Takes [`Parameter::Seed`], at most `u32::MAX`,
    /// which starts both halves; the default seed is 0. It is not related to
    /// MurmurHash3 x86_32: neither its first nor its last 4 bytes are the
    /// 32-bit digest.
    #[cfg(feature = "murmur3-x64-128")]
    #[cfg_attr(docsrs, doc(cfg(feature = "murmur3-x64-128")))]
    Murmur3X64_128,
    /// SM3 (GB/T 32905-2016, also in ISO/IEC 10118-3:2018), the 256-bit
    /// Chinese national cryptographic hash.
    #[cfg(feature = "sm3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sm3")))]
    Sm3,
    /// RIPEMD-160 (Dobbertin, Bosselaers and Preneel, 1996; ISO/IEC
    /// 10118-3), a 160-bit legacy hash kept for compatibility, such as
    /// Bitcoin addresses.
    #[cfg(feature = "ripemd160")]
    #[cfg_attr(docsrs, doc(cfg(feature = "ripemd160")))]
    Ripemd160,
    /// BLAKE2s-256 (RFC 7693): unkeyed BLAKE2s with a 32-byte digest, the
    /// hash of the WireGuard protocol.
    #[cfg(feature = "blake2s-256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "blake2s-256")))]
    Blake2s256,
    /// SHA3-384 (FIPS 202 section 6.1): the Keccak sponge with a 768-bit capacity and a 48-byte digest.
    #[cfg(feature = "sha3-384")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha3-384")))]
    Sha3_384,
    /// SHA3-224 (FIPS 202 section 6.1): the Keccak sponge with a 448-bit capacity and a 28-byte digest.
    #[cfg(feature = "sha3-224")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha3-224")))]
    Sha3_224,
    /// MD4 (RFC 1320), a broken 128-bit legacy hash whose collisions are
    /// trivial to compute, kept for compatibility, such as NTLM and ed2k.
    #[cfg(feature = "md4")]
    #[cfg_attr(docsrs, doc(cfg(feature = "md4")))]
    Md4,
    /// CRC-64/XZ: the CRC-64 (ECMA-182 polynomial, reflected, all-ones
    /// initial value and final XOR) of the `.xz` container's integrity check.
    #[cfg(feature = "crc64-xz")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc64-xz")))]
    Crc64Xz,
    /// Whirlpool (Barreto and Rijmen, revised 2003; ISO/IEC 10118-3), a
    /// 512-bit hash built on the W block cipher in Miyaguchi–Preneel mode.
    #[cfg(feature = "whirlpool")]
    #[cfg_attr(docsrs, doc(cfg(feature = "whirlpool")))]
    Whirlpool,
    /// The BSD `sum` checksum (4.3BSD `sum`; GNU `sum` and `cksum -a bsd`,
    /// BSD `cksum -o 1`): a 16-bit checksum that rotates right by one bit
    /// before adding each byte.
    #[cfg(feature = "sum-bsd")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sum-bsd")))]
    SumBsd,
    /// The System V `sum` checksum (System V Release 4 `sum`; GNU `sum -s`
    /// and `cksum -a sysv`, BSD `cksum -o 2`): the byte sum modulo 2^32,
    /// folded into 16 bits.
    #[cfg(feature = "sum-sysv")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sum-sysv")))]
    SumSysv,
    /// CRC-16/XMODEM: the 16-bit CRC with the V.41 polynomial 0x1021, taken
    /// most significant bit first from a zero register, with no final XOR.
    #[cfg(feature = "crc16-xmodem")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc16-xmodem")))]
    Crc16Xmodem,
    /// CRC-16/MODBUS: the 16-bit CRC of Modbus RTU frames, polynomial
    /// 0x8005 reflected, all-ones initial value, no final XOR.
    #[cfg(feature = "crc16-modbus")]
    #[cfg_attr(docsrs, doc(cfg(feature = "crc16-modbus")))]
    Crc16Modbus,
    /// SHA-512/224 (FIPS 180-4 section 6.7): SHA-512 with its own initial
    /// value, truncated to 224 bits.
    #[cfg(feature = "sha512-224")]
    #[cfg_attr(docsrs, doc(cfg(feature = "sha512-224")))]
    Sha512_224,
    /// BLAKE2sp-256: the 8-way parallel tree mode of BLAKE2s from the BLAKE2
    /// paper and `blake2sp-ref.c`, unkeyed, 32-byte digest.
    #[cfg(feature = "blake2sp-256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "blake2sp-256")))]
    Blake2sp256,
    /// MurmurHash2, the 32-bit `MurmurHash2` of Austin Appleby's reference
    /// implementation, as 4 little-endian bytes. Not cryptographic.
    ///
    /// The digest is the bytes the reference's 32-bit result has in memory on
    /// a little-endian machine, as for [`Algorithm::Murmur3X86_32`], so its
    /// hex is the byte reverse of the value usually quoted. Takes
    /// [`Parameter::Seed`], at most `u32::MAX`; the default seed is 0.
    ///
    /// Its first step mixes in the total length, so the whole input is held
    /// in memory until [`Hasher::finalize`]: at most 2^31 - 1 bytes, the
    /// largest length the reference's signed 32-bit `int len` can hold,
    /// beyond which [`Hasher::update`] returns [`UpdateError::InputTooLong`].
    #[cfg(feature = "murmur2")]
    #[cfg_attr(docsrs, doc(cfg(feature = "murmur2")))]
    Murmur2,
    /// CityHash64, the 64-bit `CityHash64` of Google CityHash v1.1, as the
    /// big-endian 8 bytes of its result. Not cryptographic. Takes
    /// [`Parameter::Seed`], any `u64`: with a seed it computes
    /// `CityHash64WithSeed(s, len, seed)` instead. Without a seed it is the
    /// unseeded `CityHash64`, which no seed reproduces; seed 0 in particular
    /// gives another digest. Also takes [`Parameter::Seed0`], any `u64`, but
    /// only together with the seed: with both it computes the two-seed
    /// `CityHash64WithSeeds(s, len, seed0, seed)`, whose `seed1` is the seed.
    /// `CityHash64WithSeed(s, len, seed)` is that with `seed0 = k2`
    /// (`0x9ae16a3b2f90404f`).
    ///
    /// For inputs over 64 bytes its state starts from the last 64 bytes and
    /// the length, so the whole input is held in memory until
    /// [`Hasher::finalize`]: at most 4 GiB (2^31 - 1 bytes on 32-bit
    /// targets, where a `Vec` cannot hold more), beyond which
    /// [`Hasher::update`] returns [`UpdateError::InputTooLong`].
    #[cfg(feature = "cityhash64")]
    #[cfg_attr(docsrs, doc(cfg(feature = "cityhash64")))]
    CityHash64,
    /// FarmHash Fingerprint64, the 64-bit `Fingerprint64` of Google FarmHash
    /// 1.1 (`farmhashna::Hash64`), as the big-endian 8 bytes of its result.
    /// BigQuery's `FARM_FINGERPRINT` returns the same 64 bits as a signed
    /// integer. Not cryptographic. Takes no parameter.
    #[cfg(feature = "farmhash-fingerprint64")]
    #[cfg_attr(docsrs, doc(cfg(feature = "farmhash-fingerprint64")))]
    FarmHashFingerprint64,
    /// wyhash, Wang Yi's `wyhash` of final version 4.2 (unchanged in 4.3)
    /// with the default secret, as the big-endian 8 bytes of its result. Not
    /// cryptographic. Takes [`Parameter::Seed`], any `u64`, default 0.
    #[cfg(feature = "wyhash")]
    #[cfg_attr(docsrs, doc(cfg(feature = "wyhash")))]
    Wyhash,
    /// rapidhash V3, Nicolas De Carli's `rapidhash_withSeed` of the V3
    /// release with the default secret, as the big-endian 8 bytes of its
    /// result; not `rapidhashMicro`, `rapidhashNano` or an earlier version.
    /// Not cryptographic. Takes [`Parameter::Seed`], any `u64`, default 0.
    #[cfg(feature = "rapidhash-v3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "rapidhash-v3")))]
    RapidhashV3,
    /// QuickXorHash, the OneDrive and SharePoint file hash, as Microsoft's
    /// C# reference defines it: the 20 result bytes in the order it returns
    /// them (OneDrive shows them base64-encoded). Not cryptographic.
    #[cfg(feature = "quickxorhash")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quickxorhash")))]
    QuickXorHash,
    /// KT128, the KangarooTwelve extendable-output function of RFC 9861
    /// section 3.2 (a tree of TurboSHAKE128 nodes on 12-round Keccak), with
    /// the empty customization string.
    ///
    /// Takes [`Parameter::OutputLength`], 1 to 65,536 bytes. The default is
    /// 32 bytes (256 bits), as for SHAKE128. A shorter output is a prefix of
    /// a longer one for the same input.
    #[cfg(feature = "kt128")]
    #[cfg_attr(docsrs, doc(cfg(feature = "kt128")))]
    Kt128,
    /// Streebog-256, the 256-bit hash function of GOST R 34.11-2012 (RFC
    /// 6986), with the 32 bytes of the hash code lowest byte first, as the
    /// OpenSSL GOST engine, rhash and the Linux kernel print them: the RFC's
    /// printed values with their bytes reversed.
    #[cfg(feature = "streebog-256")]
    #[cfg_attr(docsrs, doc(cfg(feature = "streebog-256")))]
    Streebog256,
    /// SipHash-1-3, the member of the SipHash-c-d family of Aumasson and
    /// Bernstein (2012) with one compression and three finalization rounds
    /// and a 64-bit result: the parameters of Rust's standard `DefaultHasher`
    /// and of Python's `str` and `bytes` hash. It shares the code of
    /// SipHash-2-4 and differs only in the round counts.
    ///
    /// The digest is the 8 bytes of the result in **little-endian** order, as
    /// for SipHash-2-4.
    ///
    /// Takes [`Parameter::Key`], exactly 16 bytes. The default is the
    /// all-zero key, with which the output is a checksum, not a MAC.
    #[cfg(feature = "siphash-1-3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "siphash-1-3")))]
    SipHash13,
}

impl Algorithm {
    const ALL: &'static [Algorithm] = &[
        #[cfg(feature = "sha256")]
        Algorithm::Sha256,
        #[cfg(feature = "sha512")]
        Algorithm::Sha512,
        #[cfg(feature = "md5")]
        Algorithm::Md5,
        #[cfg(feature = "sha1")]
        Algorithm::Sha1,
        #[cfg(feature = "crc32")]
        Algorithm::Crc32,
        #[cfg(feature = "crc32c")]
        Algorithm::Crc32c,
        #[cfg(feature = "sha384")]
        Algorithm::Sha384,
        #[cfg(feature = "xxh64")]
        Algorithm::Xxh64,
        #[cfg(feature = "blake2b-512")]
        Algorithm::Blake2b512,
        #[cfg(feature = "sha3-256")]
        Algorithm::Sha3_256,
        #[cfg(feature = "blake3")]
        Algorithm::Blake3,
        #[cfg(feature = "xxh3-64")]
        Algorithm::Xxh3_64,
        #[cfg(feature = "xxh3-128")]
        Algorithm::Xxh3_128,
        #[cfg(feature = "crc64-nvme")]
        Algorithm::Crc64Nvme,
        #[cfg(feature = "adler32")]
        Algorithm::Adler32,
        #[cfg(feature = "sha224")]
        Algorithm::Sha224,
        #[cfg(feature = "sha3-512")]
        Algorithm::Sha3_512,
        #[cfg(feature = "keccak-256")]
        Algorithm::Keccak256,
        #[cfg(feature = "siphash-2-4")]
        Algorithm::SipHash24,
        #[cfg(feature = "shake256")]
        Algorithm::Shake256,
        #[cfg(feature = "crc32-cksum")]
        Algorithm::Crc32Cksum,
        #[cfg(feature = "shake128")]
        Algorithm::Shake128,
        #[cfg(feature = "sha512-256")]
        Algorithm::Sha512_256,
        #[cfg(feature = "xxh32")]
        Algorithm::Xxh32,
        #[cfg(feature = "fnv1a-64")]
        Algorithm::Fnv1a64,
        #[cfg(feature = "fnv1a-32")]
        Algorithm::Fnv1a32,
        #[cfg(feature = "murmur3-x86-32")]
        Algorithm::Murmur3X86_32,
        #[cfg(feature = "murmur3-x64-128")]
        Algorithm::Murmur3X64_128,
        #[cfg(feature = "sm3")]
        Algorithm::Sm3,
        #[cfg(feature = "ripemd160")]
        Algorithm::Ripemd160,
        #[cfg(feature = "blake2s-256")]
        Algorithm::Blake2s256,
        #[cfg(feature = "sha3-384")]
        Algorithm::Sha3_384,
        #[cfg(feature = "sha3-224")]
        Algorithm::Sha3_224,
        #[cfg(feature = "md4")]
        Algorithm::Md4,
        #[cfg(feature = "crc64-xz")]
        Algorithm::Crc64Xz,
        #[cfg(feature = "whirlpool")]
        Algorithm::Whirlpool,
        #[cfg(feature = "sum-bsd")]
        Algorithm::SumBsd,
        #[cfg(feature = "sum-sysv")]
        Algorithm::SumSysv,
        #[cfg(feature = "crc16-xmodem")]
        Algorithm::Crc16Xmodem,
        #[cfg(feature = "crc16-modbus")]
        Algorithm::Crc16Modbus,
        #[cfg(feature = "sha512-224")]
        Algorithm::Sha512_224,
        #[cfg(feature = "blake2sp-256")]
        Algorithm::Blake2sp256,
        #[cfg(feature = "murmur2")]
        Algorithm::Murmur2,
        #[cfg(feature = "cityhash64")]
        Algorithm::CityHash64,
        #[cfg(feature = "farmhash-fingerprint64")]
        Algorithm::FarmHashFingerprint64,
        #[cfg(feature = "wyhash")]
        Algorithm::Wyhash,
        #[cfg(feature = "rapidhash-v3")]
        Algorithm::RapidhashV3,
        #[cfg(feature = "quickxorhash")]
        Algorithm::QuickXorHash,
        #[cfg(feature = "kt128")]
        Algorithm::Kt128,
        #[cfg(feature = "streebog-256")]
        Algorithm::Streebog256,
        #[cfg(feature = "siphash-1-3")]
        Algorithm::SipHash13,
    ];

    /// The algorithms compiled into this build, in declaration order.
    ///
    /// The slice holds one entry per enabled algorithm feature and is empty
    /// when no algorithm feature is enabled.
    pub fn all() -> &'static [Algorithm] {
        Self::ALL
    }

    /// The canonical lowercase name, such as `"sha256"`.
    ///
    /// The name is identical to the algorithm's Cargo feature and to the name
    /// `hasher list` prints.
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "sha256")]
            Algorithm::Sha256 => "sha256",
            #[cfg(feature = "sha512")]
            Algorithm::Sha512 => "sha512",
            #[cfg(feature = "md5")]
            Algorithm::Md5 => "md5",
            #[cfg(feature = "sha1")]
            Algorithm::Sha1 => "sha1",
            #[cfg(feature = "crc32")]
            Algorithm::Crc32 => "crc32",
            #[cfg(feature = "crc32c")]
            Algorithm::Crc32c => "crc32c",
            #[cfg(feature = "sha384")]
            Algorithm::Sha384 => "sha384",
            #[cfg(feature = "xxh64")]
            Algorithm::Xxh64 => "xxh64",
            #[cfg(feature = "blake2b-512")]
            Algorithm::Blake2b512 => "blake2b-512",
            #[cfg(feature = "sha3-256")]
            Algorithm::Sha3_256 => "sha3-256",
            #[cfg(feature = "blake3")]
            Algorithm::Blake3 => "blake3",
            #[cfg(feature = "xxh3-64")]
            Algorithm::Xxh3_64 => "xxh3-64",
            #[cfg(feature = "xxh3-128")]
            Algorithm::Xxh3_128 => "xxh3-128",
            #[cfg(feature = "crc64-nvme")]
            Algorithm::Crc64Nvme => "crc64-nvme",
            #[cfg(feature = "adler32")]
            Algorithm::Adler32 => "adler32",
            #[cfg(feature = "sha224")]
            Algorithm::Sha224 => "sha224",
            #[cfg(feature = "sha3-512")]
            Algorithm::Sha3_512 => "sha3-512",
            #[cfg(feature = "keccak-256")]
            Algorithm::Keccak256 => "keccak-256",
            #[cfg(feature = "siphash-2-4")]
            Algorithm::SipHash24 => "siphash-2-4",
            #[cfg(feature = "shake256")]
            Algorithm::Shake256 => "shake256",
            #[cfg(feature = "crc32-cksum")]
            Algorithm::Crc32Cksum => "crc32-cksum",
            #[cfg(feature = "shake128")]
            Algorithm::Shake128 => "shake128",
            #[cfg(feature = "sha512-256")]
            Algorithm::Sha512_256 => "sha512-256",
            #[cfg(feature = "xxh32")]
            Algorithm::Xxh32 => "xxh32",
            #[cfg(feature = "fnv1a-64")]
            Algorithm::Fnv1a64 => "fnv1a-64",
            #[cfg(feature = "fnv1a-32")]
            Algorithm::Fnv1a32 => "fnv1a-32",
            #[cfg(feature = "murmur3-x86-32")]
            Algorithm::Murmur3X86_32 => "murmur3-x86-32",
            #[cfg(feature = "murmur3-x64-128")]
            Algorithm::Murmur3X64_128 => "murmur3-x64-128",
            #[cfg(feature = "sm3")]
            Algorithm::Sm3 => "sm3",
            #[cfg(feature = "ripemd160")]
            Algorithm::Ripemd160 => "ripemd160",
            #[cfg(feature = "blake2s-256")]
            Algorithm::Blake2s256 => "blake2s-256",
            #[cfg(feature = "sha3-384")]
            Algorithm::Sha3_384 => "sha3-384",
            #[cfg(feature = "sha3-224")]
            Algorithm::Sha3_224 => "sha3-224",
            #[cfg(feature = "md4")]
            Algorithm::Md4 => "md4",
            #[cfg(feature = "crc64-xz")]
            Algorithm::Crc64Xz => "crc64-xz",
            #[cfg(feature = "whirlpool")]
            Algorithm::Whirlpool => "whirlpool",
            #[cfg(feature = "sum-bsd")]
            Algorithm::SumBsd => "sum-bsd",
            #[cfg(feature = "sum-sysv")]
            Algorithm::SumSysv => "sum-sysv",
            #[cfg(feature = "crc16-xmodem")]
            Algorithm::Crc16Xmodem => "crc16-xmodem",
            #[cfg(feature = "crc16-modbus")]
            Algorithm::Crc16Modbus => "crc16-modbus",
            #[cfg(feature = "sha512-224")]
            Algorithm::Sha512_224 => "sha512-224",
            #[cfg(feature = "blake2sp-256")]
            Algorithm::Blake2sp256 => "blake2sp-256",
            #[cfg(feature = "murmur2")]
            Algorithm::Murmur2 => "murmur2",
            #[cfg(feature = "cityhash64")]
            Algorithm::CityHash64 => "cityhash64",
            #[cfg(feature = "farmhash-fingerprint64")]
            Algorithm::FarmHashFingerprint64 => "farmhash-fingerprint64",
            #[cfg(feature = "wyhash")]
            Algorithm::Wyhash => "wyhash",
            #[cfg(feature = "rapidhash-v3")]
            Algorithm::RapidhashV3 => "rapidhash-v3",
            #[cfg(feature = "quickxorhash")]
            Algorithm::QuickXorHash => "quickxorhash",
            #[cfg(feature = "kt128")]
            Algorithm::Kt128 => "kt128",
            #[cfg(feature = "streebog-256")]
            Algorithm::Streebog256 => "streebog-256",
            #[cfg(feature = "siphash-1-3")]
            Algorithm::SipHash13 => "siphash-1-3",
        }
    }

    /// The parameters this algorithm accepts in [`Hasher::with_params`].
    ///
    /// XXH32, XXH64, XXH3-64, XXH3-128, both MurmurHash3 variants,
    /// MurmurHash2, CityHash64, wyhash and rapidhash V3 take
    /// [`Parameter::Seed`], CityHash64 also takes [`Parameter::Seed0`],
    /// SipHash-2-4 and SipHash-1-3 take [`Parameter::Key`], XXH3-64 and
    /// XXH3-128 also take [`Parameter::Key`] (a custom secret, which excludes
    /// the seed: [`ParamError::ExclusiveParameters`]), and SHAKE256,
    /// SHAKE128 and KT128 take [`Parameter::OutputLength`]; every other
    /// algorithm takes no parameter and returns an empty slice.
    pub fn parameters(self) -> &'static [Parameter] {
        match self {
            #[cfg(feature = "sha256")]
            Algorithm::Sha256 => &[],
            #[cfg(feature = "sha512")]
            Algorithm::Sha512 => &[],
            #[cfg(feature = "md5")]
            Algorithm::Md5 => &[],
            #[cfg(feature = "sha1")]
            Algorithm::Sha1 => &[],
            #[cfg(feature = "crc32")]
            Algorithm::Crc32 => &[],
            #[cfg(feature = "crc32c")]
            Algorithm::Crc32c => &[],
            #[cfg(feature = "sha384")]
            Algorithm::Sha384 => &[],
            #[cfg(feature = "xxh64")]
            Algorithm::Xxh64 => &[Parameter::Seed],
            #[cfg(feature = "blake2b-512")]
            Algorithm::Blake2b512 => &[],
            #[cfg(feature = "sha3-256")]
            Algorithm::Sha3_256 => &[],
            #[cfg(feature = "blake3")]
            Algorithm::Blake3 => &[],
            #[cfg(feature = "xxh3-64")]
            Algorithm::Xxh3_64 => &[Parameter::Seed, Parameter::Key],
            #[cfg(feature = "xxh3-128")]
            Algorithm::Xxh3_128 => &[Parameter::Seed, Parameter::Key],
            #[cfg(feature = "crc64-nvme")]
            Algorithm::Crc64Nvme => &[],
            #[cfg(feature = "adler32")]
            Algorithm::Adler32 => &[],
            #[cfg(feature = "sha224")]
            Algorithm::Sha224 => &[],
            #[cfg(feature = "sha3-512")]
            Algorithm::Sha3_512 => &[],
            #[cfg(feature = "keccak-256")]
            Algorithm::Keccak256 => &[],
            #[cfg(feature = "siphash-2-4")]
            Algorithm::SipHash24 => &[Parameter::Key],
            #[cfg(feature = "shake256")]
            Algorithm::Shake256 => &[Parameter::OutputLength],
            #[cfg(feature = "crc32-cksum")]
            Algorithm::Crc32Cksum => &[],
            #[cfg(feature = "shake128")]
            Algorithm::Shake128 => &[Parameter::OutputLength],
            #[cfg(feature = "sha512-256")]
            Algorithm::Sha512_256 => &[],
            #[cfg(feature = "xxh32")]
            Algorithm::Xxh32 => &[Parameter::Seed],
            #[cfg(feature = "fnv1a-64")]
            Algorithm::Fnv1a64 => &[],
            #[cfg(feature = "fnv1a-32")]
            Algorithm::Fnv1a32 => &[],
            #[cfg(feature = "murmur3-x86-32")]
            Algorithm::Murmur3X86_32 => &[Parameter::Seed],
            #[cfg(feature = "murmur3-x64-128")]
            Algorithm::Murmur3X64_128 => &[Parameter::Seed],
            #[cfg(feature = "sm3")]
            Algorithm::Sm3 => &[],
            #[cfg(feature = "ripemd160")]
            Algorithm::Ripemd160 => &[],
            #[cfg(feature = "blake2s-256")]
            Algorithm::Blake2s256 => &[],
            #[cfg(feature = "sha3-384")]
            Algorithm::Sha3_384 => &[],
            #[cfg(feature = "sha3-224")]
            Algorithm::Sha3_224 => &[],
            #[cfg(feature = "md4")]
            Algorithm::Md4 => &[],
            #[cfg(feature = "crc64-xz")]
            Algorithm::Crc64Xz => &[],
            #[cfg(feature = "whirlpool")]
            Algorithm::Whirlpool => &[],
            #[cfg(feature = "sum-bsd")]
            Algorithm::SumBsd => &[],
            #[cfg(feature = "sum-sysv")]
            Algorithm::SumSysv => &[],
            #[cfg(feature = "crc16-xmodem")]
            Algorithm::Crc16Xmodem => &[],
            #[cfg(feature = "crc16-modbus")]
            Algorithm::Crc16Modbus => &[],
            #[cfg(feature = "sha512-224")]
            Algorithm::Sha512_224 => &[],
            #[cfg(feature = "blake2sp-256")]
            Algorithm::Blake2sp256 => &[],
            #[cfg(feature = "murmur2")]
            Algorithm::Murmur2 => &[Parameter::Seed],
            #[cfg(feature = "cityhash64")]
            Algorithm::CityHash64 => &[Parameter::Seed, Parameter::Seed0],
            #[cfg(feature = "farmhash-fingerprint64")]
            Algorithm::FarmHashFingerprint64 => &[],
            #[cfg(feature = "wyhash")]
            Algorithm::Wyhash => &[Parameter::Seed],
            #[cfg(feature = "rapidhash-v3")]
            Algorithm::RapidhashV3 => &[Parameter::Seed],
            #[cfg(feature = "quickxorhash")]
            Algorithm::QuickXorHash => &[],
            #[cfg(feature = "kt128")]
            Algorithm::Kt128 => &[Parameter::OutputLength],
            #[cfg(feature = "streebog-256")]
            Algorithm::Streebog256 => &[],
            #[cfg(feature = "siphash-1-3")]
            Algorithm::SipHash13 => &[Parameter::Key],
        }
    }

    /// The key lengths in bytes, as an inclusive range, that an algorithm
    /// taking [`Parameter::Key`] accepts; `None` for the others.
    fn key_lengths(self) -> Option<(usize, usize)> {
        match self {
            #[cfg(feature = "siphash-2-4")]
            Algorithm::SipHash24 => Some((siphash::KEY_LEN, siphash::KEY_LEN)),
            #[cfg(feature = "siphash-1-3")]
            Algorithm::SipHash13 => Some((siphash::KEY_LEN, siphash::KEY_LEN)),
            #[cfg(feature = "xxh3-64")]
            Algorithm::Xxh3_64 => Some((xxh3::SECRET_LEN_MIN, xxh3::SECRET_LEN_MAX)),
            #[cfg(feature = "xxh3-128")]
            Algorithm::Xxh3_128 => Some((xxh3::SECRET_LEN_MIN, xxh3::SECRET_LEN_MAX)),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Two parameters this algorithm accepts, in the order of
    /// [`Algorithm::parameters`], that cannot be set together; `None` when
    /// any combination is accepted.
    fn exclusive_parameters(self) -> Option<(Parameter, Parameter)> {
        match self {
            // The reference's `withSecret` functions take no seed.
            #[cfg(feature = "xxh3-64")]
            Algorithm::Xxh3_64 => Some((Parameter::Seed, Parameter::Key)),
            #[cfg(feature = "xxh3-128")]
            Algorithm::Xxh3_128 => Some((Parameter::Seed, Parameter::Key)),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The largest seed an algorithm taking [`Parameter::Seed`] accepts, when
    /// it is below `u64::MAX`; `None` for the others.
    fn max_seed(self) -> Option<u64> {
        match self {
            #[cfg(feature = "xxh32")]
            Algorithm::Xxh32 => Some(u64::from(u32::MAX)),
            #[cfg(feature = "murmur3-x86-32")]
            Algorithm::Murmur3X86_32 => Some(u64::from(u32::MAX)),
            #[cfg(feature = "murmur3-x64-128")]
            Algorithm::Murmur3X64_128 => Some(u64::from(u32::MAX)),
            #[cfg(feature = "murmur2")]
            Algorithm::Murmur2 => Some(u64::from(u32::MAX)),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The output lengths in bytes, as an inclusive range, that an algorithm
    /// taking [`Parameter::OutputLength`] accepts; `None` for the others.
    fn output_lengths(self) -> Option<(usize, usize)> {
        match self {
            #[cfg(feature = "shake256")]
            Algorithm::Shake256 => Some(shake::OUTPUT_LENS_256),
            #[cfg(feature = "shake128")]
            Algorithm::Shake128 => Some(shake::OUTPUT_LENS_128),
            #[cfg(feature = "kt128")]
            Algorithm::Kt128 => Some(kt128::OUTPUT_LENS),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Whether [`Hasher::digest_reader_parallel`] can hash one stream of this
    /// algorithm on several threads. True for BLAKE3, CRC-32, CRC-32C,
    /// CRC-64/NVME, Adler-32, the POSIX `cksum` CRC and CRC-64/XZ; every
    /// other algorithm is hashed sequentially by that method.
    pub fn supports_parallel(self) -> bool {
        match self {
            #[cfg(feature = "blake3")]
            Algorithm::Blake3 => true,
            #[cfg(feature = "crc32")]
            Algorithm::Crc32 => true,
            #[cfg(feature = "crc32c")]
            Algorithm::Crc32c => true,
            #[cfg(feature = "crc64-nvme")]
            Algorithm::Crc64Nvme => true,
            #[cfg(feature = "adler32")]
            Algorithm::Adler32 => true,
            #[cfg(feature = "crc32-cksum")]
            Algorithm::Crc32Cksum => true,
            #[cfg(feature = "crc64-xz")]
            Algorithm::Crc64Xz => true,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Whether [`Hasher::with_execution`] with [`Execution::simd`] would use
    /// an accelerated back end for this algorithm: one is compiled in (the
    /// `simd` feature) and the running CPU supports its instructions.
    ///
    /// Today true, in a build with `simd`, for SHA-256, SHA-224 and SHA-1 on
    /// AArch64 CPUs with the SHA-2 instructions (which include SHA-1), for
    /// CRC-32 and CRC-32C on AArch64 CPUs with the CRC32 instructions, for
    /// SHA-512, SHA-384, SHA-512/256 and SHA-512/224 on AArch64 CPUs with
    /// the ARMv8.2 SHA-512 instructions, for CRC-64/NVME and CRC-64/XZ on
    /// AArch64 CPUs with the PMULL carry-less multiply, for BLAKE3 on AArch64 CPUs with NEON (four
    /// chunks at a time), and for XXH3-64 and XXH3-128 on AArch64 CPUs with
    /// NEON (the stripes of inputs longer than 240 bytes); on x86-64, for
    /// CRC-32, CRC-64/NVME and CRC-64/XZ on CPUs with PCLMULQDQ, for CRC-32C on
    /// CPUs with SSE4.2, for BLAKE3 with SSE2 (every x86-64 CPU; four chunks
    /// at a time) and for XXH3-64 and XXH3-128 with SSE2 (every x86-64
    /// CPU; the stripes of inputs longer than 240 bytes); false for every algorithm without that feature. See [`simd_compiled`] to tell the two cases apart.
    pub fn accelerated(self) -> bool {
        match self {
            #[cfg(feature = "sha256")]
            Algorithm::Sha256 => sha256::accelerated(),
            #[cfg(feature = "sha224")]
            Algorithm::Sha224 => sha256::accelerated(),
            #[cfg(feature = "sha1")]
            Algorithm::Sha1 => sha1::accelerated(),
            #[cfg(feature = "crc32")]
            Algorithm::Crc32 => crc32::accelerated(),
            #[cfg(feature = "crc32c")]
            Algorithm::Crc32c => crc32c::accelerated(),
            #[cfg(feature = "sha512")]
            Algorithm::Sha512 => sha512::accelerated(),
            #[cfg(feature = "sha384")]
            Algorithm::Sha384 => sha512::accelerated(),
            #[cfg(feature = "sha512-256")]
            Algorithm::Sha512_256 => sha512::accelerated(),
            #[cfg(feature = "sha512-224")]
            Algorithm::Sha512_224 => sha512::accelerated(),
            #[cfg(feature = "crc64-nvme")]
            Algorithm::Crc64Nvme => crc64_nvme::accelerated(),
            #[cfg(feature = "crc64-xz")]
            Algorithm::Crc64Xz => crc64_xz::accelerated(),
            #[cfg(feature = "blake3")]
            Algorithm::Blake3 => blake3::accelerated(),
            #[cfg(feature = "xxh3-64")]
            Algorithm::Xxh3_64 => xxh3::accelerated(),
            #[cfg(feature = "xxh3-128")]
            Algorithm::Xxh3_128 => xxh3::accelerated(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }
}

/// Whether this build of the library has the `simd` feature, which compiles
/// in the accelerated back ends.
///
/// When this is false, [`Algorithm::accelerated`] is false for every
/// algorithm; when it is true, that method also checks the running CPU.
pub const fn simd_compiled() -> bool {
    cfg!(feature = "simd")
}

/// The default algorithm is SHA-256.
#[cfg(feature = "sha256")]
#[cfg_attr(docsrs, doc(cfg(feature = "sha256")))]
impl Default for Algorithm {
    fn default() -> Self {
        Algorithm::Sha256
    }
}

/// Why [`Hasher::update`] rejected an input. A rejected update leaves the
/// hasher unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpdateError {
    /// The input exceeds the algorithm's maximum message length.
    ///
    /// For the algorithms that hold the whole input in memory until
    /// [`Hasher::finalize`], the maximum is 2^31 - 1 bytes for MurmurHash2
    /// (its reference takes the length as a signed 32-bit `int`) and 4 GiB
    /// for CityHash64, at most 2^31 - 1 bytes on 32-bit targets.
    InputTooLong,
    /// The memory to hold the input could not be allocated.
    ///
    /// Only the algorithms that hold the whole input in memory until
    /// [`Hasher::finalize`], MurmurHash2 and CityHash64, report it, rather
    /// than aborting the process.
    OutOfMemory,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            UpdateError::InputTooLong => "input exceeds the algorithm's message length limit",
            UpdateError::OutOfMemory => "not enough memory to buffer the input",
        })
    }
}

impl std::error::Error for UpdateError {}

impl UpdateError {
    /// The `io::Error` that the reader methods return for this error: kind
    /// `OutOfMemory` for [`UpdateError::OutOfMemory`] and `InvalidData` for
    /// [`UpdateError::InputTooLong`], carrying the `UpdateError` itself, so
    /// the message is its message and `get_ref` returns it. Every reader
    /// path, sequential and parallel, converts through this one function.
    pub(crate) fn into_io_error(self) -> io::Error {
        let kind = match self {
            UpdateError::InputTooLong => io::ErrorKind::InvalidData,
            UpdateError::OutOfMemory => io::ErrorKind::OutOfMemory,
        };
        io::Error::new(kind, self)
    }
}

/// A parameter that an algorithm may accept, as listed by [`Algorithm::parameters`].
///
/// More parameters will be added, so the enum is non-exhaustive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Parameter {
    /// A seed of up to 64 bits, set with [`Params::seed`]. Each seeded
    /// algorithm fixes the largest seed it accepts.
    Seed,
    /// A secret key of bytes, set with [`Params::key`]. Each keyed algorithm
    /// fixes the lengths it accepts.
    Key,
    /// The output length in bytes of an extendable-output function, set with
    /// [`Params::output_length`]. Each such algorithm fixes the lengths it
    /// accepts and its default.
    OutputLength,
    /// The first seed `seed0` of CityHash64's two-seed form
    /// `CityHash64WithSeeds(s, len, seed0, seed1)`, any `u64`, set with
    /// [`Params::seed0`]. [`Parameter::Seed`] is its `seed1`, and `seed0` is
    /// accepted only together with it ([`ParamError::Seed0WithoutSeed`]).
    Seed0,
}

impl Parameter {
    /// The lowercase name, such as `"seed"`; hyphenated when it has more than
    /// one word, as in `"output-length"`.
    pub fn name(self) -> &'static str {
        match self {
            Parameter::Seed => "seed",
            Parameter::Key => "key",
            Parameter::OutputLength => "output-length",
            Parameter::Seed0 => "seed0",
        }
    }
}

/// A set of algorithm parameters for [`Hasher::with_params`].
///
/// Every parameter starts unset, which means the algorithm's default. Set one
/// with its builder method, such as [`Params::seed`], and read it back with its
/// getter, such as [`Params::get_seed`]. The fields are private, so parameters
/// can be added in later versions without breaking code that builds a `Params`.
/// [`Params::new`] and [`Params::default`] both give the empty set.
///
/// The key is secret. The `Debug` output shows only whether a key is set and
/// its length, never its bytes, and `==` compares two keys of the same length
/// in time that does not depend on where they differ. The key bytes are not
/// erased from memory when a `Params` is dropped.
#[derive(Clone, Default)]
pub struct Params {
    seed: Option<u64>,
    key: Option<Vec<u8>>,
    output_length: Option<usize>,
    seed0: Option<u64>,
}

impl fmt::Debug for Params {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// Stands in for the key bytes in the `Debug` output.
        struct Redacted(usize);
        impl fmt::Debug for Redacted {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "<{} bytes redacted>", self.0)
            }
        }
        formatter
            .debug_struct("Params")
            .field("seed", &self.seed)
            .field("key", &self.key.as_ref().map(|key| Redacted(key.len())))
            .field("output_length", &self.output_length)
            .field("seed0", &self.seed0)
            .finish()
    }
}

impl PartialEq for Params {
    fn eq(&self, other: &Self) -> bool {
        let keys_equal = match (&self.key, &other.key) {
            (None, None) => true,
            (Some(left), Some(right)) => constant_time_eq(left, right),
            _ => false,
        };
        // Every comparison always runs, so no other field short-circuits the key.
        (self.seed == other.seed)
            & keys_equal
            & (self.output_length == other.output_length)
            & (self.seed0 == other.seed0)
    }
}

impl Eq for Params {}

/// Whether two byte strings are equal. The length is not secret and is
/// compared first; for equal lengths every byte pair is combined, with no
/// exit that depends on the data.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let difference = left
        .iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b));
    std::hint::black_box(difference) == 0
}

impl Params {
    /// The empty set: every parameter unset.
    pub const fn new() -> Self {
        Self {
            seed: None,
            key: None,
            output_length: None,
            seed0: None,
        }
    }

    /// Sets [`Parameter::Seed`]. XXH64, XXH3-64, XXH3-128, CityHash64, wyhash
    /// and rapidhash V3 accept any `u64`; XXH32, both MurmurHash3 variants
    /// and MurmurHash2 accept at most `u32::MAX`, and
    /// [`Hasher::with_params`] rejects a larger seed with
    /// [`ParamError::InvalidSeed`]. Seed 0 gives the same digest as no seed,
    /// except for CityHash64, where no seed is the unseeded `CityHash64` and
    /// every seed, 0 included, selects `CityHash64WithSeed`, or with
    /// [`Params::seed0`] `CityHash64WithSeeds`, whose `seed1` it is.
    #[must_use]
    pub const fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// The seed, or `None` if it is unset.
    pub const fn get_seed(&self) -> Option<u64> {
        self.seed
    }

    /// Sets [`Parameter::Key`] to a copy of `key`. SipHash-2-4 and
    /// SipHash-1-3 accept exactly 16 bytes, k0 then k1 in the byte order of the specification.
    /// XXH3-64 and XXH3-128 take the key as a custom secret of 136 to 4,096
    /// bytes, used in place of the default secret for every input length
    /// (the reference's `XXH3_64bits_withSecret` and
    /// `XXH3_128bits_withSecret`), and not together with a seed.
    /// [`Hasher::with_params`] rejects any other length with
    /// [`ParamError::InvalidKeyLength`]. Setting the key again replaces it.
    #[must_use]
    pub fn key(mut self, key: &[u8]) -> Self {
        self.key = Some(key.to_vec());
        self
    }

    /// The key, or `None` if it is unset.
    pub fn get_key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    /// Sets [`Parameter::OutputLength`], in bytes. SHAKE256, SHAKE128 and
    /// KT128 accept 1 to 65,536 bytes; [`Hasher::with_params`] rejects any
    /// other length with [`ParamError::InvalidOutputLength`]. Setting it to the
    /// algorithm's default (64 for SHAKE256, 32 for SHAKE128 and KT128) gives the same
    /// digest as leaving it unset.
    #[must_use]
    pub const fn output_length(mut self, bytes: usize) -> Self {
        self.output_length = Some(bytes);
        self
    }

    /// The output length in bytes, or `None` if it is unset.
    pub const fn get_output_length(&self) -> Option<usize> {
        self.output_length
    }

    /// Sets [`Parameter::Seed0`], the first seed of CityHash64's two-seed
    /// form, which accepts any `u64`. It needs [`Params::seed`] as well:
    /// with both, CityHash64 computes `CityHash64WithSeeds(s, len, seed0,
    /// seed)`, and [`Hasher::with_params`] rejects `seed0` alone with
    /// [`ParamError::Seed0WithoutSeed`]. Seed0 `k2` (`0x9ae16a3b2f90404f`)
    /// gives the same digest as the seed alone, `CityHash64WithSeed`.
    #[must_use]
    pub const fn seed0(mut self, seed0: u64) -> Self {
        self.seed0 = Some(seed0);
        self
    }

    /// The first seed `seed0`, or `None` if it is unset.
    pub const fn get_seed0(&self) -> Option<u64> {
        self.seed0
    }

    /// The parameters that are set, in declaration order of [`Parameter`].
    fn set_parameters(&self) -> impl Iterator<Item = Parameter> {
        [
            (Parameter::Seed, self.seed.is_some()),
            (Parameter::Key, self.key.is_some()),
            (Parameter::OutputLength, self.output_length.is_some()),
            (Parameter::Seed0, self.seed0.is_some()),
        ]
        .into_iter()
        .filter_map(|(parameter, set)| set.then_some(parameter))
    }
}

/// A [`Params`] set that [`Hasher::with_params`] cannot use with the algorithm.
///
/// More kinds of error will be added with more parameters, so the enum is
/// non-exhaustive. Every variant
/// names the algorithm and the parameter, available through
/// [`ParamError::algorithm`] and [`ParamError::parameter`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ParamError {
    /// The parameter is set, but the algorithm does not accept it: it is not
    /// listed in [`Algorithm::parameters`]. This holds even when the value
    /// equals the default of the algorithms that accept it.
    Unsupported {
        /// The algorithm that was requested.
        algorithm: Algorithm,
        /// The parameter it does not accept.
        parameter: Parameter,
    },
    /// The algorithm takes [`Parameter::Key`], but the key set with
    /// [`Params::key`] is `actual` bytes long, outside the accepted lengths
    /// `min..=max` (equal for an algorithm with one key length, such as
    /// SipHash with 16). The key bytes are not recorded.
    InvalidKeyLength {
        /// The algorithm that was requested.
        algorithm: Algorithm,
        /// The shortest key length it accepts, in bytes.
        min: usize,
        /// The longest key length it accepts, in bytes.
        max: usize,
        /// The key length that was set, in bytes.
        actual: usize,
    },
    /// The algorithm takes [`Parameter::OutputLength`], but the length set
    /// with [`Params::output_length`] is `actual` bytes, outside the accepted
    /// lengths `min..=max` (1 to 65,536 for SHAKE256, SHAKE128 and KT128).
    InvalidOutputLength {
        /// The algorithm that was requested.
        algorithm: Algorithm,
        /// The shortest output length it accepts, in bytes.
        min: usize,
        /// The longest output length it accepts, in bytes.
        max: usize,
        /// The output length that was set, in bytes.
        actual: usize,
    },
    /// The algorithm takes [`Parameter::Seed`], but the seed set with
    /// [`Params::seed`] is `actual`, above the largest seed `max` it accepts
    /// (`u32::MAX` for XXH32 and both MurmurHash3 variants). The seed is never
    /// truncated.
    InvalidSeed {
        /// The algorithm that was requested.
        algorithm: Algorithm,
        /// The largest seed it accepts.
        max: u64,
        /// The seed that was set.
        actual: u64,
    },
    /// The algorithm takes [`Parameter::Seed0`] only together with
    /// [`Parameter::Seed`] (CityHash64, whose two-seed form needs both), but
    /// [`Params::seed0`] was set without [`Params::seed`].
    Seed0WithoutSeed {
        /// The algorithm that was requested.
        algorithm: Algorithm,
    },
    /// The algorithm accepts both parameters, but not together: XXH3-64 and
    /// XXH3-128 take either [`Parameter::Seed`] or [`Parameter::Key`] (a
    /// custom secret), not both, even when the seed is 0.
    /// [`ParamError::parameter`] returns `second`.
    ExclusiveParameters {
        /// The algorithm that was requested.
        algorithm: Algorithm,
        /// The first of the two parameters, in the order of
        /// [`Algorithm::parameters`].
        first: Parameter,
        /// The second of the two parameters.
        second: Parameter,
    },
}

impl ParamError {
    /// The algorithm that was requested.
    pub fn algorithm(&self) -> Algorithm {
        match *self {
            ParamError::Unsupported { algorithm, .. } => algorithm,
            ParamError::InvalidKeyLength { algorithm, .. } => algorithm,
            ParamError::InvalidOutputLength { algorithm, .. } => algorithm,
            ParamError::InvalidSeed { algorithm, .. } => algorithm,
            ParamError::Seed0WithoutSeed { algorithm } => algorithm,
            ParamError::ExclusiveParameters { algorithm, .. } => algorithm,
        }
    }

    /// The parameter the error concerns.
    pub fn parameter(&self) -> Parameter {
        match *self {
            ParamError::Unsupported { parameter, .. } => parameter,
            ParamError::InvalidKeyLength { .. } => Parameter::Key,
            ParamError::InvalidOutputLength { .. } => Parameter::OutputLength,
            ParamError::InvalidSeed { .. } => Parameter::Seed,
            ParamError::Seed0WithoutSeed { .. } => Parameter::Seed0,
            ParamError::ExclusiveParameters { second, .. } => second,
        }
    }
}

impl fmt::Display for ParamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParamError::Unsupported {
                algorithm,
                parameter,
            } => write!(
                formatter,
                "{} does not support the {} parameter",
                algorithm.name(),
                parameter.name()
            ),
            ParamError::InvalidKeyLength {
                algorithm,
                min,
                max,
                actual,
            } => {
                write!(formatter, "{} takes a key of ", algorithm.name())?;
                if min == max {
                    write!(formatter, "exactly {min} bytes")?;
                } else {
                    write!(formatter, "{min} to {max} bytes")?;
                }
                write!(formatter, ", not {actual}")
            }
            ParamError::InvalidOutputLength {
                algorithm,
                min,
                max,
                actual,
            } => {
                write!(formatter, "{} takes an output length of ", algorithm.name())?;
                if min == max {
                    write!(formatter, "exactly {min} bytes")?;
                } else {
                    write!(formatter, "{min} to {max} bytes")?;
                }
                write!(formatter, ", not {actual}")
            }
            ParamError::InvalidSeed {
                algorithm,
                max,
                actual,
            } => write!(
                formatter,
                "{} takes a seed of at most {max}, not {actual}",
                algorithm.name()
            ),
            ParamError::Seed0WithoutSeed { algorithm } => write!(
                formatter,
                "{} takes seed0 only together with seed",
                algorithm.name()
            ),
            ParamError::ExclusiveParameters {
                algorithm,
                first,
                second,
            } => write!(
                formatter,
                "{} takes either {} or {}, not both",
                algorithm.name(),
                first.name(),
                second.name()
            ),
        }
    }
}

impl std::error::Error for ParamError {}

/// How a [`Hasher`] computes its digest, for [`Hasher::with_execution`].
///
/// Unlike [`Params`], nothing here changes the digest. Today it holds one
/// switch, set with [`Execution::simd`]. [`Execution::new`] and
/// [`Execution::default`] both give the portable code. The fields are
/// private, so options can be added in later versions. The thread budget of
/// one read is the `max_threads` argument of
/// [`Hasher::digest_reader_parallel`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Execution {
    simd: bool,
}

impl Execution {
    /// The default: the portable code for every algorithm.
    pub const fn new() -> Self {
        Self { simd: false }
    }

    /// Requests the accelerated back end where one is compiled in and the CPU
    /// supports it ([`Algorithm::accelerated`]). Elsewhere the portable code
    /// runs; that is not an error, and the digest is the same.
    #[must_use]
    pub const fn simd(mut self, simd: bool) -> Self {
        self.simd = simd;
        self
    }

    /// Whether the accelerated back ends are requested.
    pub const fn get_simd(&self) -> bool {
        self.simd
    }
}

/// The final digest and the algorithm that produced it.
///
/// A digest does not record the parameters, such as a seed, that the hasher
/// was built with: digests of the same algorithm with different seeds compare
/// only by their bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Digest {
    algorithm: Algorithm,
    bytes: Vec<u8>,
}

impl Digest {
    /// The algorithm that produced this digest.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The digest bytes, in the order they are printed.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The digest as lowercase hex, two digits per byte.
    pub fn to_hex(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Incremental hash state. Create one instance per input.
pub struct Hasher {
    state: State,
}

// The variants differ in size by design: `Blake3` is boxed, and which variant
// is the largest depends on the features enabled, so some feature subsets
// trip this lint and others do not. The unit test on `size_of::<Hasher>()`
// bounds the whole enum.
#[allow(clippy::large_enum_variant)]
enum State {
    #[cfg(feature = "sha256")]
    Sha256(sha256::Sha256),
    #[cfg(feature = "sha512")]
    Sha512(sha512::Sha512),
    #[cfg(feature = "md5")]
    Md5(md5::Md5),
    #[cfg(feature = "sha1")]
    Sha1(sha1::Sha1),
    #[cfg(feature = "crc32")]
    Crc32(crc32::Crc32),
    #[cfg(feature = "crc32c")]
    Crc32c(crc32c::Crc32c),
    #[cfg(feature = "sha384")]
    Sha384(sha384::Sha384),
    #[cfg(feature = "xxh64")]
    Xxh64(xxh64::Xxh64),
    #[cfg(feature = "blake2b-512")]
    Blake2b512(blake2b::Blake2b512),
    #[cfg(feature = "sha3-256")]
    Sha3_256(sha3::Sha3_256),
    /// Boxed: the 54-entry subtree stack makes this state far larger than the others.
    #[cfg(feature = "blake3")]
    Blake3(Box<blake3::Blake3>),
    #[cfg(feature = "xxh3-64")]
    Xxh3_64(xxh3::Xxh3_64),
    #[cfg(feature = "xxh3-128")]
    Xxh3_128(xxh3::Xxh3_128),
    #[cfg(feature = "crc64-nvme")]
    Crc64Nvme(crc64_nvme::Crc64Nvme),
    #[cfg(feature = "adler32")]
    Adler32(adler32::Adler32),
    #[cfg(feature = "sha224")]
    Sha224(sha224::Sha224),
    #[cfg(feature = "sha3-512")]
    Sha3_512(sha3::Sha3_512),
    #[cfg(feature = "keccak-256")]
    Keccak256(keccak256::Keccak256),
    #[cfg(feature = "siphash-2-4")]
    SipHash24(siphash::SipHash24),
    #[cfg(feature = "shake256")]
    Shake256(shake::Shake256),
    #[cfg(feature = "crc32-cksum")]
    Crc32Cksum(crc32_cksum::Crc32Cksum),
    #[cfg(feature = "shake128")]
    Shake128(shake::Shake128),
    #[cfg(feature = "sha512-256")]
    Sha512_256(sha512_256::Sha512_256),
    #[cfg(feature = "xxh32")]
    Xxh32(xxh32::Xxh32),
    #[cfg(feature = "fnv1a-64")]
    Fnv1a64(fnv::Fnv1a64),
    #[cfg(feature = "fnv1a-32")]
    Fnv1a32(fnv::Fnv1a32),
    #[cfg(feature = "murmur3-x86-32")]
    Murmur3X86_32(murmur3::Murmur3X86_32),
    #[cfg(feature = "murmur3-x64-128")]
    Murmur3X64_128(murmur3::Murmur3X64_128),
    #[cfg(feature = "sm3")]
    Sm3(sm3::Sm3),
    #[cfg(feature = "ripemd160")]
    Ripemd160(ripemd160::Ripemd160),
    #[cfg(feature = "blake2s-256")]
    Blake2s256(blake2s::Blake2s256),
    #[cfg(feature = "sha3-384")]
    Sha3_384(sha3::Sha3_384),
    #[cfg(feature = "sha3-224")]
    Sha3_224(sha3::Sha3_224),
    #[cfg(feature = "md4")]
    Md4(md4::Md4),
    #[cfg(feature = "crc64-xz")]
    Crc64Xz(crc64_xz::Crc64Xz),
    #[cfg(feature = "whirlpool")]
    Whirlpool(whirlpool::Whirlpool),
    #[cfg(feature = "sum-bsd")]
    SumBsd(sum_bsd::SumBsd),
    #[cfg(feature = "sum-sysv")]
    SumSysv(sum_sysv::SumSysv),
    #[cfg(feature = "crc16-xmodem")]
    Crc16Xmodem(crc16_xmodem::Crc16Xmodem),
    #[cfg(feature = "crc16-modbus")]
    Crc16Modbus(crc16_modbus::Crc16Modbus),
    #[cfg(feature = "sha512-224")]
    Sha512_224(sha512_224::Sha512_224),
    // Boxed: nine BLAKE2s states and eight held blocks, about 900 bytes.
    #[cfg(feature = "blake2sp-256")]
    Blake2sp256(Box<blake2sp::Blake2sp256>),
    // The seed and the buffered input, a `Vec`.
    #[cfg(feature = "murmur2")]
    Murmur2(murmur2::Murmur2),
    // The buffered input, a `Vec`, and the optional pair of seeds.
    #[cfg(feature = "cityhash64")]
    CityHash64(cityhash64::CityHash64),
    // Two held 64-byte chunks and the loop state, about 190 bytes.
    #[cfg(feature = "farmhash-fingerprint64")]
    FarmHashFingerprint64(farmhash::FarmHashFingerprint64),
    // The three lanes, up to 47 held bytes, the last 16 consumed bytes and
    // the length, about 110 bytes.
    #[cfg(feature = "wyhash")]
    Wyhash(wyhash::Wyhash),
    // The seven lanes, up to 112 held bytes and the last 16 consumed bytes,
    // about 190 bytes.
    #[cfg(feature = "rapidhash-v3")]
    RapidhashV3(rapidhash::RapidhashV3),
    // The 160 phase sums, the phase and the length, about 180 bytes.
    #[cfg(feature = "quickxorhash")]
    QuickXorHash(quickxorhash::QuickXorHash),
    // Boxed: two TurboSHAKE128 sponges, about 440 bytes.
    #[cfg(feature = "kt128")]
    Kt128(Box<kt128::Kt128>),
    // h, N, EPSILON and one block, about 260 bytes.
    #[cfg(feature = "streebog-256")]
    Streebog256(streebog::Streebog256),
    #[cfg(feature = "siphash-1-3")]
    SipHash13(siphash::SipHash13),
}

impl Hasher {
    /// A hasher with the algorithm's default parameters.
    ///
    /// Equivalent to [`Hasher::with_params`] with [`Params::new`], which cannot fail.
    pub fn new(algorithm: Algorithm) -> Self {
        // No `Params` is built here: one holds an optional heap-allocated key,
        // and constructing and dropping it costs a measurable share of a
        // short hash (see "One core" in `docs/benchmarks.md`).
        Self::build(algorithm, None, None, None, None, false)
    }

    /// A hasher with the given parameters.
    ///
    /// Unset parameters take the algorithm's default. A parameter that is set
    /// but not listed in [`Algorithm::parameters`] is the error
    /// [`ParamError::Unsupported`], even when its value equals the default.
    /// A key of a length the algorithm does not accept is the error
    /// [`ParamError::InvalidKeyLength`], an output length it does not
    /// accept is the error [`ParamError::InvalidOutputLength`], a seed
    /// above the largest it accepts is the error [`ParamError::InvalidSeed`],
    /// a `seed0` without a seed is the error
    /// [`ParamError::Seed0WithoutSeed`], and two parameters the algorithm
    /// does not take together (a seed and a key for XXH3-64 and XXH3-128)
    /// are the error [`ParamError::ExclusiveParameters`].
    pub fn with_params(algorithm: Algorithm, params: &Params) -> Result<Self, ParamError> {
        Self::with_execution(algorithm, params, &Execution::new())
    }

    /// A hasher with the given parameters and execution options.
    ///
    /// `params` is checked as in [`Hasher::with_params`], which is this
    /// function with [`Execution::new`]. With [`Execution::simd`], the hasher
    /// uses the algorithm's accelerated back end when
    /// [`Algorithm::accelerated`] is true, and the portable code otherwise.
    /// The choice is made here, once, and the digest does not depend on it.
    pub fn with_execution(
        algorithm: Algorithm,
        params: &Params,
        execution: &Execution,
    ) -> Result<Self, ParamError> {
        let accepted = algorithm.parameters();
        if let Some(parameter) = params
            .set_parameters()
            .find(|parameter| !accepted.contains(parameter))
        {
            return Err(ParamError::Unsupported {
                algorithm,
                parameter,
            });
        }
        if let Some((first, second)) = algorithm.exclusive_parameters() {
            let is_set = |wanted| params.set_parameters().any(|parameter| parameter == wanted);
            if is_set(first) && is_set(second) {
                return Err(ParamError::ExclusiveParameters {
                    algorithm,
                    first,
                    second,
                });
            }
        }
        // A key reaches here only for an algorithm that accepts one.
        match (params.key.as_deref(), algorithm.key_lengths()) {
            (Some(key), Some((min, max))) if !(min..=max).contains(&key.len()) => {
                return Err(ParamError::InvalidKeyLength {
                    algorithm,
                    min,
                    max,
                    actual: key.len(),
                });
            }
            _ => {}
        }
        // Likewise an output length.
        match (params.output_length, algorithm.output_lengths()) {
            (Some(length), Some((min, max))) if !(min..=max).contains(&length) => {
                return Err(ParamError::InvalidOutputLength {
                    algorithm,
                    min,
                    max,
                    actual: length,
                });
            }
            _ => {}
        }
        // Likewise a seed.
        match (params.seed, algorithm.max_seed()) {
            (Some(seed), Some(max)) if seed > max => {
                return Err(ParamError::InvalidSeed {
                    algorithm,
                    max,
                    actual: seed,
                });
            }
            _ => {}
        }
        // `seed0` reaches here only for CityHash64, whose two-seed form
        // needs the seed as well.
        if params.seed0.is_some() && params.seed.is_none() {
            return Err(ParamError::Seed0WithoutSeed { algorithm });
        }
        Ok(Self::build(
            algorithm,
            params.seed,
            params.seed0,
            params.key.as_deref(),
            params.output_length,
            execution.simd,
        ))
    }

    /// Builds the state from parameters the algorithm accepts, with values
    /// already checked; `None` is the algorithm's default.
    // Only the seeded, keyed and variable-length algorithms read the
    // parameters, and only the algorithms with an accelerated back end read
    // `simd`, so a build with some algorithm features off can leave any of
    // them unused. With `all`, every one is read.
    #[cfg_attr(not(feature = "all"), allow(unused_variables))]
    fn build(
        algorithm: Algorithm,
        seed: Option<u64>,
        seed0: Option<u64>,
        key: Option<&[u8]>,
        output_length: Option<usize>,
        simd: bool,
    ) -> Self {
        let state = match algorithm {
            #[cfg(feature = "sha256")]
            Algorithm::Sha256 => State::Sha256(sha256::Sha256::new().with_simd(simd)),
            #[cfg(feature = "sha512")]
            Algorithm::Sha512 => State::Sha512(sha512::Sha512::new().with_simd(simd)),
            #[cfg(feature = "md5")]
            Algorithm::Md5 => State::Md5(md5::Md5::new()),
            #[cfg(feature = "sha1")]
            Algorithm::Sha1 => State::Sha1(sha1::Sha1::new().with_simd(simd)),
            #[cfg(feature = "crc32")]
            Algorithm::Crc32 => State::Crc32(crc32::Crc32::new().with_simd(simd)),
            #[cfg(feature = "crc32c")]
            Algorithm::Crc32c => State::Crc32c(crc32c::Crc32c::new().with_simd(simd)),
            #[cfg(feature = "sha384")]
            Algorithm::Sha384 => State::Sha384(sha384::Sha384::new().with_simd(simd)),
            #[cfg(feature = "xxh64")]
            Algorithm::Xxh64 => State::Xxh64(xxh64::Xxh64::new(seed.unwrap_or(0))),
            #[cfg(feature = "blake2b-512")]
            Algorithm::Blake2b512 => State::Blake2b512(blake2b::Blake2b512::new()),
            #[cfg(feature = "sha3-256")]
            Algorithm::Sha3_256 => State::Sha3_256(sha3::Sha3_256::new()),
            #[cfg(feature = "blake3")]
            Algorithm::Blake3 => State::Blake3(Box::new(blake3::Blake3::new().with_simd(simd))),
            #[cfg(feature = "xxh3-64")]
            Algorithm::Xxh3_64 => {
                // `with_params` has rejected a seed with a key.
                let state = match key {
                    Some(secret) => xxh3::Xxh3_64::with_secret(secret),
                    None => xxh3::Xxh3_64::new(seed.unwrap_or(0)),
                };
                State::Xxh3_64(state.with_simd(simd))
            }
            #[cfg(feature = "xxh3-128")]
            Algorithm::Xxh3_128 => {
                // `with_params` has rejected a seed with a key.
                let state = match key {
                    Some(secret) => xxh3::Xxh3_128::with_secret(secret),
                    None => xxh3::Xxh3_128::new(seed.unwrap_or(0)),
                };
                State::Xxh3_128(state.with_simd(simd))
            }
            #[cfg(feature = "crc64-nvme")]
            Algorithm::Crc64Nvme => State::Crc64Nvme(crc64_nvme::Crc64Nvme::new().with_simd(simd)),
            #[cfg(feature = "adler32")]
            Algorithm::Adler32 => State::Adler32(adler32::Adler32::new()),
            #[cfg(feature = "sha224")]
            Algorithm::Sha224 => State::Sha224(sha224::Sha224::new().with_simd(simd)),
            #[cfg(feature = "sha3-512")]
            Algorithm::Sha3_512 => State::Sha3_512(sha3::Sha3_512::new()),
            #[cfg(feature = "keccak-256")]
            Algorithm::Keccak256 => State::Keccak256(keccak256::Keccak256::new()),
            // The length was checked in `with_execution`; no key is the zero key.
            #[cfg(feature = "siphash-2-4")]
            Algorithm::SipHash24 => {
                let key = key.map_or([0; siphash::KEY_LEN], |key| {
                    key.try_into()
                        .expect("key length checked in with_execution")
                });
                State::SipHash24(siphash::SipHash24::new(&key))
            }
            // The length was checked in `with_execution`.
            #[cfg(feature = "shake256")]
            Algorithm::Shake256 => State::Shake256(shake::Shake256::new(
                output_length.unwrap_or(shake::DEFAULT_OUTPUT_LEN_256),
            )),
            #[cfg(feature = "crc32-cksum")]
            Algorithm::Crc32Cksum => State::Crc32Cksum(crc32_cksum::Crc32Cksum::new()),
            // The length was checked in `with_execution`.
            #[cfg(feature = "shake128")]
            Algorithm::Shake128 => State::Shake128(shake::Shake128::new(
                output_length.unwrap_or(shake::DEFAULT_OUTPUT_LEN_128),
            )),
            #[cfg(feature = "sha512-256")]
            Algorithm::Sha512_256 => {
                State::Sha512_256(sha512_256::Sha512_256::new().with_simd(simd))
            }
            // The range was checked in `with_execution`.
            #[cfg(feature = "xxh32")]
            Algorithm::Xxh32 => State::Xxh32(xxh32::Xxh32::new(seed.map_or(0, |seed| {
                u32::try_from(seed).expect("seed range checked in with_execution")
            }))),
            #[cfg(feature = "fnv1a-64")]
            Algorithm::Fnv1a64 => State::Fnv1a64(fnv::Fnv1a64::new()),
            #[cfg(feature = "fnv1a-32")]
            Algorithm::Fnv1a32 => State::Fnv1a32(fnv::Fnv1a32::new()),
            // The range was checked in `with_execution`.
            #[cfg(feature = "murmur3-x86-32")]
            Algorithm::Murmur3X86_32 => {
                State::Murmur3X86_32(murmur3::Murmur3X86_32::new(seed.map_or(0, |seed| {
                    u32::try_from(seed).expect("seed range checked in with_execution")
                })))
            }
            // The range was checked in `with_execution`.
            #[cfg(feature = "murmur3-x64-128")]
            Algorithm::Murmur3X64_128 => {
                State::Murmur3X64_128(murmur3::Murmur3X64_128::new(seed.map_or(0, |seed| {
                    u32::try_from(seed).expect("seed range checked in with_execution")
                })))
            }
            #[cfg(feature = "sm3")]
            Algorithm::Sm3 => State::Sm3(sm3::Sm3::new()),
            #[cfg(feature = "ripemd160")]
            Algorithm::Ripemd160 => State::Ripemd160(ripemd160::Ripemd160::new()),
            #[cfg(feature = "blake2s-256")]
            Algorithm::Blake2s256 => State::Blake2s256(blake2s::Blake2s256::new()),
            #[cfg(feature = "sha3-384")]
            Algorithm::Sha3_384 => State::Sha3_384(sha3::Sha3_384::new()),
            #[cfg(feature = "sha3-224")]
            Algorithm::Sha3_224 => State::Sha3_224(sha3::Sha3_224::new()),
            #[cfg(feature = "md4")]
            Algorithm::Md4 => State::Md4(md4::Md4::new()),
            #[cfg(feature = "crc64-xz")]
            Algorithm::Crc64Xz => State::Crc64Xz(crc64_xz::Crc64Xz::new().with_simd(simd)),
            #[cfg(feature = "whirlpool")]
            Algorithm::Whirlpool => State::Whirlpool(whirlpool::Whirlpool::new()),
            #[cfg(feature = "sum-bsd")]
            Algorithm::SumBsd => State::SumBsd(sum_bsd::SumBsd::new()),
            #[cfg(feature = "sum-sysv")]
            Algorithm::SumSysv => State::SumSysv(sum_sysv::SumSysv::new()),
            #[cfg(feature = "crc16-xmodem")]
            Algorithm::Crc16Xmodem => State::Crc16Xmodem(crc16_xmodem::Crc16Xmodem::new()),
            #[cfg(feature = "crc16-modbus")]
            Algorithm::Crc16Modbus => State::Crc16Modbus(crc16_modbus::Crc16Modbus::new()),
            #[cfg(feature = "sha512-224")]
            Algorithm::Sha512_224 => {
                State::Sha512_224(sha512_224::Sha512_224::new().with_simd(simd))
            }
            #[cfg(feature = "blake2sp-256")]
            Algorithm::Blake2sp256 => State::Blake2sp256(Box::new(blake2sp::Blake2sp256::new())),
            // The range was checked in `with_execution`.
            #[cfg(feature = "murmur2")]
            Algorithm::Murmur2 => State::Murmur2(murmur2::Murmur2::new(seed.map_or(0, |seed| {
                u32::try_from(seed).expect("seed range checked in with_execution")
            }))),
            #[cfg(feature = "cityhash64")]
            Algorithm::CityHash64 => State::CityHash64(cityhash64::CityHash64::new(seed, seed0)),
            #[cfg(feature = "farmhash-fingerprint64")]
            Algorithm::FarmHashFingerprint64 => {
                State::FarmHashFingerprint64(farmhash::FarmHashFingerprint64::new())
            }
            #[cfg(feature = "wyhash")]
            Algorithm::Wyhash => State::Wyhash(wyhash::Wyhash::new(seed.unwrap_or(0))),
            #[cfg(feature = "rapidhash-v3")]
            Algorithm::RapidhashV3 => {
                State::RapidhashV3(rapidhash::RapidhashV3::new(seed.unwrap_or(0)))
            }
            #[cfg(feature = "quickxorhash")]
            Algorithm::QuickXorHash => State::QuickXorHash(quickxorhash::QuickXorHash::new()),
            // The length was checked in `with_execution`.
            #[cfg(feature = "kt128")]
            Algorithm::Kt128 => State::Kt128(Box::new(kt128::Kt128::new(
                output_length.unwrap_or(kt128::DEFAULT_OUTPUT_LEN),
            ))),
            #[cfg(feature = "streebog-256")]
            Algorithm::Streebog256 => State::Streebog256(streebog::Streebog256::new()),
            // The length was checked in `with_execution`; no key is the zero key.
            #[cfg(feature = "siphash-1-3")]
            Algorithm::SipHash13 => {
                let key = key.map_or([0; siphash::KEY_LEN], |key| {
                    key.try_into()
                        .expect("key length checked in with_execution")
                });
                State::SipHash13(siphash::SipHash13::new(&key))
            }
        };
        Self { state }
    }

    /// Append bytes in message order. A rejected update leaves the state unchanged.
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        match self.state {
            #[cfg(feature = "sha256")]
            State::Sha256(ref mut state) => state.update(bytes),
            #[cfg(feature = "sha512")]
            State::Sha512(ref mut state) => state.update(bytes),
            #[cfg(feature = "md5")]
            State::Md5(ref mut state) => state.update(bytes),
            #[cfg(feature = "sha1")]
            State::Sha1(ref mut state) => state.update(bytes),
            #[cfg(feature = "crc32")]
            State::Crc32(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "crc32c")]
            State::Crc32c(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "sha384")]
            State::Sha384(ref mut state) => state.update(bytes),
            #[cfg(feature = "xxh64")]
            State::Xxh64(ref mut state) => state.update(bytes),
            #[cfg(feature = "blake2b-512")]
            State::Blake2b512(ref mut state) => state.update(bytes),
            #[cfg(feature = "sha3-256")]
            State::Sha3_256(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "blake3")]
            State::Blake3(ref mut state) => state.update(bytes),
            #[cfg(feature = "xxh3-64")]
            State::Xxh3_64(ref mut state) => state.update(bytes),
            #[cfg(feature = "xxh3-128")]
            State::Xxh3_128(ref mut state) => state.update(bytes),
            #[cfg(feature = "crc64-nvme")]
            State::Crc64Nvme(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "adler32")]
            State::Adler32(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "sha224")]
            State::Sha224(ref mut state) => state.update(bytes),
            #[cfg(feature = "sha3-512")]
            State::Sha3_512(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "keccak-256")]
            State::Keccak256(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "siphash-2-4")]
            State::SipHash24(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "shake256")]
            State::Shake256(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            // The byte count is part of the checksum, so it can overflow.
            #[cfg(feature = "crc32-cksum")]
            State::Crc32Cksum(ref mut state) => state.update(bytes),
            #[cfg(feature = "shake128")]
            State::Shake128(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "sha512-256")]
            State::Sha512_256(ref mut state) => state.update(bytes),
            // The length enters the result modulo 2^32, so it has no limit.
            #[cfg(feature = "xxh32")]
            State::Xxh32(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            // The hash is all the state; nothing counts the length.
            #[cfg(feature = "fnv1a-64")]
            State::Fnv1a64(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "fnv1a-32")]
            State::Fnv1a32(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            // The length enters the result modulo 2^32, so it has no limit.
            #[cfg(feature = "murmur3-x86-32")]
            State::Murmur3X86_32(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "murmur3-x64-128")]
            State::Murmur3X64_128(ref mut state) => state.update(bytes),
            #[cfg(feature = "sm3")]
            State::Sm3(ref mut state) => state.update(bytes),
            #[cfg(feature = "ripemd160")]
            State::Ripemd160(ref mut state) => state.update(bytes),
            #[cfg(feature = "blake2s-256")]
            State::Blake2s256(ref mut state) => state.update(bytes),
            #[cfg(feature = "sha3-384")]
            State::Sha3_384(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "sha3-224")]
            State::Sha3_224(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "md4")]
            State::Md4(ref mut state) => state.update(bytes),
            #[cfg(feature = "crc64-xz")]
            State::Crc64Xz(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "whirlpool")]
            State::Whirlpool(ref mut state) => state.update(bytes),
            #[cfg(feature = "sum-bsd")]
            State::SumBsd(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "sum-sysv")]
            State::SumSysv(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "crc16-xmodem")]
            State::Crc16Xmodem(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "crc16-modbus")]
            State::Crc16Modbus(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "sha512-224")]
            State::Sha512_224(ref mut state) => state.update(bytes),
            #[cfg(feature = "blake2sp-256")]
            State::Blake2sp256(ref mut state) => state.update(bytes),
            #[cfg(feature = "murmur2")]
            State::Murmur2(ref mut state) => state.update(bytes),
            #[cfg(feature = "cityhash64")]
            State::CityHash64(ref mut state) => state.update(bytes),
            // Only the length modulo 64 enters the result; nothing counts it.
            #[cfg(feature = "farmhash-fingerprint64")]
            State::FarmHashFingerprint64(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "wyhash")]
            State::Wyhash(ref mut state) => state.update(bytes),
            // Only the bytes after the last block are counted, at most 112.
            #[cfg(feature = "rapidhash-v3")]
            State::RapidhashV3(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            #[cfg(feature = "quickxorhash")]
            State::QuickXorHash(ref mut state) => state.update(bytes),
            // The number of leaf chunks is part of the final node, so it can
            // overflow.
            #[cfg(feature = "kt128")]
            State::Kt128(ref mut state) => state.update(bytes),
            // N and EPSILON are defined modulo 2^512, so there is no limit.
            #[cfg(feature = "streebog-256")]
            State::Streebog256(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
            // Like SipHash-2-4, only the length modulo 256 is used.
            #[cfg(feature = "siphash-1-3")]
            State::SipHash13(ref mut state) => {
                state.update(bytes);
                Ok(())
            }
        }
    }

    /// Consume the state and produce the digest.
    pub fn finalize(self) -> Digest {
        match self.state {
            #[cfg(feature = "sha256")]
            State::Sha256(state) => Digest {
                algorithm: Algorithm::Sha256,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "sha512")]
            State::Sha512(state) => Digest {
                algorithm: Algorithm::Sha512,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "md5")]
            State::Md5(state) => Digest {
                algorithm: Algorithm::Md5,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "sha1")]
            State::Sha1(state) => Digest {
                algorithm: Algorithm::Sha1,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "crc32")]
            State::Crc32(state) => Digest {
                algorithm: Algorithm::Crc32,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "crc32c")]
            State::Crc32c(state) => Digest {
                algorithm: Algorithm::Crc32c,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "sha384")]
            State::Sha384(state) => Digest {
                algorithm: Algorithm::Sha384,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "xxh64")]
            State::Xxh64(state) => Digest {
                algorithm: Algorithm::Xxh64,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "blake2b-512")]
            State::Blake2b512(state) => Digest {
                algorithm: Algorithm::Blake2b512,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "sha3-256")]
            State::Sha3_256(state) => Digest {
                algorithm: Algorithm::Sha3_256,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "blake3")]
            State::Blake3(state) => Digest {
                algorithm: Algorithm::Blake3,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "xxh3-64")]
            State::Xxh3_64(state) => Digest {
                algorithm: Algorithm::Xxh3_64,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // High 64 bits first, each half big-endian: the canonical form.
            #[cfg(feature = "xxh3-128")]
            State::Xxh3_128(state) => Digest {
                algorithm: Algorithm::Xxh3_128,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "crc64-nvme")]
            State::Crc64Nvme(state) => Digest {
                algorithm: Algorithm::Crc64Nvme,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // s2 in the high 16 bits, most significant byte first, as RFC 1950 stores it.
            #[cfg(feature = "adler32")]
            State::Adler32(state) => Digest {
                algorithm: Algorithm::Adler32,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "sha224")]
            State::Sha224(state) => Digest {
                algorithm: Algorithm::Sha224,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "sha3-512")]
            State::Sha3_512(state) => Digest {
                algorithm: Algorithm::Sha3_512,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "keccak-256")]
            State::Keccak256(state) => Digest {
                algorithm: Algorithm::Keccak256,
                bytes: state.finalize().to_vec(),
            },
            // Little-endian, as the reference implementation writes the result.
            #[cfg(feature = "siphash-2-4")]
            State::SipHash24(state) => Digest {
                algorithm: Algorithm::SipHash24,
                bytes: state.finalize().to_le_bytes().to_vec(),
            },
            #[cfg(feature = "shake256")]
            State::Shake256(state) => Digest {
                algorithm: Algorithm::Shake256,
                bytes: state.finalize(),
            },
            // Big-endian, as for CRC-32: `cksum` prints the same value in decimal.
            #[cfg(feature = "crc32-cksum")]
            State::Crc32Cksum(state) => Digest {
                algorithm: Algorithm::Crc32Cksum,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "shake128")]
            State::Shake128(state) => Digest {
                algorithm: Algorithm::Shake128,
                bytes: state.finalize(),
            },
            #[cfg(feature = "sha512-256")]
            State::Sha512_256(state) => Digest {
                algorithm: Algorithm::Sha512_256,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "xxh32")]
            State::Xxh32(state) => Digest {
                algorithm: Algorithm::Xxh32,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "fnv1a-64")]
            State::Fnv1a64(state) => Digest {
                algorithm: Algorithm::Fnv1a64,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "fnv1a-32")]
            State::Fnv1a32(state) => Digest {
                algorithm: Algorithm::Fnv1a32,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The reference implementation's output bytes on a little-endian
            // machine.
            #[cfg(feature = "murmur3-x86-32")]
            State::Murmur3X86_32(state) => Digest {
                algorithm: Algorithm::Murmur3X86_32,
                bytes: state.finalize().to_le_bytes().to_vec(),
            },
            // `h1` then `h2`, each little-endian: the reference's output
            // bytes on a little-endian machine.
            #[cfg(feature = "murmur3-x64-128")]
            State::Murmur3X64_128(state) => {
                let (h1, h2) = state.finalize();
                let mut bytes = h1.to_le_bytes().to_vec();
                bytes.extend_from_slice(&h2.to_le_bytes());
                Digest {
                    algorithm: Algorithm::Murmur3X64_128,
                    bytes,
                }
            }
            #[cfg(feature = "sm3")]
            State::Sm3(state) => Digest {
                algorithm: Algorithm::Sm3,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "ripemd160")]
            State::Ripemd160(state) => Digest {
                algorithm: Algorithm::Ripemd160,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "blake2s-256")]
            State::Blake2s256(state) => Digest {
                algorithm: Algorithm::Blake2s256,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "sha3-384")]
            State::Sha3_384(state) => Digest {
                algorithm: Algorithm::Sha3_384,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "sha3-224")]
            State::Sha3_224(state) => Digest {
                algorithm: Algorithm::Sha3_224,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "md4")]
            State::Md4(state) => Digest {
                algorithm: Algorithm::Md4,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "crc64-xz")]
            State::Crc64Xz(state) => Digest {
                algorithm: Algorithm::Crc64Xz,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "whirlpool")]
            State::Whirlpool(state) => Digest {
                algorithm: Algorithm::Whirlpool,
                bytes: state.finalize().to_vec(),
            },
            // The 16-bit checksum, most significant byte first, as GNU `cksum --raw` writes it.
            #[cfg(feature = "sum-bsd")]
            State::SumBsd(state) => Digest {
                algorithm: Algorithm::SumBsd,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The folded 16-bit sum, most significant byte first, as GNU `cksum --raw` writes it.
            #[cfg(feature = "sum-sysv")]
            State::SumSysv(state) => Digest {
                algorithm: Algorithm::SumSysv,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The 16-bit register, most significant byte first, the order in
            // which XMODEM transmits it.
            #[cfg(feature = "crc16-xmodem")]
            State::Crc16Xmodem(state) => Digest {
                algorithm: Algorithm::Crc16Xmodem,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The 16-bit register, most significant byte first, as the other
            // CRCs print it; Modbus RTU transmits the low byte first.
            #[cfg(feature = "crc16-modbus")]
            State::Crc16Modbus(state) => Digest {
                algorithm: Algorithm::Crc16Modbus,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            #[cfg(feature = "sha512-224")]
            State::Sha512_224(state) => Digest {
                algorithm: Algorithm::Sha512_224,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "blake2sp-256")]
            State::Blake2sp256(state) => Digest {
                algorithm: Algorithm::Blake2sp256,
                bytes: state.finalize().to_vec(),
            },
            // The reference's result as it is in memory on a little-endian
            // machine, as for MurmurHash3 x86_32.
            #[cfg(feature = "murmur2")]
            State::Murmur2(state) => Digest {
                algorithm: Algorithm::Murmur2,
                bytes: state.finalize().to_le_bytes().to_vec(),
            },
            // The 64-bit result as a big-endian integer, as for XXH64.
            #[cfg(feature = "cityhash64")]
            State::CityHash64(state) => Digest {
                algorithm: Algorithm::CityHash64,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The 64-bit result as a big-endian integer, as for XXH64.
            #[cfg(feature = "farmhash-fingerprint64")]
            State::FarmHashFingerprint64(state) => Digest {
                algorithm: Algorithm::FarmHashFingerprint64,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The 64-bit result as a big-endian integer, as for XXH64.
            #[cfg(feature = "wyhash")]
            State::Wyhash(state) => Digest {
                algorithm: Algorithm::Wyhash,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The 64-bit result as a big-endian integer, as for XXH64.
            #[cfg(feature = "rapidhash-v3")]
            State::RapidhashV3(state) => Digest {
                algorithm: Algorithm::RapidhashV3,
                bytes: state.finalize().to_be_bytes().to_vec(),
            },
            // The 20 bytes in the reference's order.
            #[cfg(feature = "quickxorhash")]
            State::QuickXorHash(state) => Digest {
                algorithm: Algorithm::QuickXorHash,
                bytes: state.finalize().to_vec(),
            },
            #[cfg(feature = "kt128")]
            State::Kt128(state) => Digest {
                algorithm: Algorithm::Kt128,
                bytes: state.finalize(),
            },
            // MSB_256 of the hash code, lowest byte first.
            #[cfg(feature = "streebog-256")]
            State::Streebog256(state) => Digest {
                algorithm: Algorithm::Streebog256,
                bytes: state.finalize().to_vec(),
            },
            // Little-endian, as for SipHash-2-4.
            #[cfg(feature = "siphash-1-3")]
            State::SipHash13(state) => Digest {
                algorithm: Algorithm::SipHash13,
                bytes: state.finalize().to_le_bytes().to_vec(),
            },
        }
    }

    /// Feed a stream through EOF into this hasher, then produce the digest.
    ///
    /// Interrupted reads are retried. Other read errors are returned
    /// unchanged, and an [`UpdateError`] from [`Hasher::update`] (a length
    /// overflow, or for MurmurHash2 and CityHash64 also a failed allocation)
    /// becomes an `io::Error` that carries it, so its message is the
    /// error's: of kind `InvalidData` for [`UpdateError::InputTooLong`] and
    /// `OutOfMemory` for [`UpdateError::OutOfMemory`].
    ///
    /// Reads start in a 32 KiB buffer on the stack. Once more than 32 KiB
    /// have been read, the rest of the stream is read through a 256 KiB
    /// buffer, allocated on the heap once and freed when the call returns.
    /// A stream of at most 32 KiB therefore makes no allocation for the
    /// buffer, and a longer one makes exactly one, whatever sizes the reader
    /// returns. The stack use stays at 32 KiB.
    pub fn digest_reader(mut self, mut reader: impl io::Read) -> io::Result<Digest> {
        let mut consumed = 0;
        let mut stack_buffer = [0; STACK_READ_BUFFER_SIZE];
        while consumed <= STACK_READ_BUFFER_SIZE {
            match self.read_into(&mut reader, &mut stack_buffer)? {
                0 => return Ok(self.finalize()),
                count => consumed += count,
            }
        }
        let mut heap_buffer = vec![0; READ_BUFFER_SIZE];
        while self.read_into(&mut reader, &mut heap_buffer)? != 0 {}
        Ok(self.finalize())
    }

    /// Feed a stream through EOF into this hasher, hashing it on up to
    /// `max_threads` worker threads where the algorithm allows, then produce
    /// the digest.
    ///
    /// The digest is always the one [`Hasher::digest_reader`] gives for the
    /// same hasher and stream: it never depends on the thread count or on how
    /// the reader splits its reads. Only algorithms for which
    /// [`Algorithm::supports_parallel`] is true, today BLAKE3, CRC-32,
    /// CRC-32C, CRC-64/NVME, CRC-64/XZ, Adler-32 and the POSIX `cksum` CRC,
    /// use threads; for every other algorithm, and when `max_threads` is 0 or 1,
    /// this is exactly [`Hasher::digest_reader`]. The hasher may have received
    /// [`Hasher::update`] calls before.
    ///
    /// `max_threads` counts the threads that hash; the calling thread only
    /// reads and merges. It is capped at 64. The stream is read on the calling
    /// thread, so the reader need not be `Send`. The calling thread first
    /// hashes what it reads through a 32 KiB stack buffer, as
    /// [`Hasher::digest_reader`] does, until more than 32 KiB have arrived:
    /// between 32 and 64 KiB, depending on the sizes the reader returns (two
    /// full reads for a reader that fills the buffer). It then reads the
    /// stream up to 1 MiB into a buffer without hashing it: if the stream
    /// ends there, the calling thread hashes the buffer, and otherwise the
    /// buffered bytes are split across the workers with the rest, so no
    /// thread starts for a stream of less than 1 MiB and a longer one is
    /// split from (about) its start. A CRC with its accelerated back end
    /// selected is the exception: it hashes the first 1 MiB (or a little
    /// more) on the calling thread as it arrives, through a 256 KiB buffer,
    /// and splits only the rest, because there buffering measured slower.
    /// For BLAKE3, the calling thread then hashes until the hasher's total
    /// input reaches the next multiple of 256 KiB. From there the stream is
    /// read in 256 KiB segments; every segment that is followed by more input
    /// is hashed by a worker thread, and the last segment by the calling
    /// thread. Workers are spawned only when a segment is handed out and
    /// every existing worker is busy, so a stream that ends within the first
    /// segment after that point spawns no thread. The threshold and segment
    /// size were chosen from AArch64 measurements and may change. The workers
    /// are scoped threads that exit before this method returns, also on error.
    /// If a thread cannot be spawned, no further spawn is tried and the
    /// existing workers are used; with none, the stream is hashed on the
    /// calling thread.
    ///
    /// Memory: a 32 KiB stack buffer; then either the buffered bytes, in
    /// 256 KiB heap chunks allocated as they fill (at most 1 MiB, four
    /// chunks), or for an accelerated CRC one 256 KiB heap buffer; and at most
    /// `threads + 1` segment buffers of 256 KiB, where `threads` is the number
    /// of workers spawned (one more after a failed spawn, never more than
    /// `max_threads + 1` with the cap applied), allocated once each. All are
    /// freed when the call returns.
    ///
    /// Errors are those of [`Hasher::digest_reader`]: interrupted reads are
    /// retried, other read errors are returned unchanged, and an
    /// [`UpdateError`] becomes an `io::Error` that carries it, of kind
    /// `InvalidData` for a length overflow and `OutOfMemory` for a failed
    /// allocation. A panic
    /// in a worker thread propagates.
    pub fn digest_reader_parallel(
        self,
        reader: impl io::Read,
        max_threads: usize,
    ) -> io::Result<Digest> {
        self.digest_reader_parallel_with(
            reader,
            max_threads,
            PARALLEL_THRESHOLD,
            PARALLEL_SEGMENT_SIZE,
        )
    }

    /// Whether `digest_reader_parallel` buffers the bytes before the
    /// threshold unhashed, to split them across the workers if more input
    /// follows. Not for a CRC with its accelerated back end selected: it
    /// hashes about as fast as the bytes can be copied, so buffering them and
    /// copying them again into segments costs more than hashing them as they
    /// arrive (`docs/benchmarks.md`, "Buffering the threshold").
    fn buffers_prefix(&self) -> bool {
        match self.state {
            #[cfg(feature = "crc32")]
            State::Crc32(ref state) => !state.is_accelerated(),
            #[cfg(feature = "crc32c")]
            State::Crc32c(ref state) => !state.is_accelerated(),
            #[cfg(feature = "crc64-nvme")]
            State::Crc64Nvme(ref state) => !state.is_accelerated(),
            #[cfg(feature = "crc64-xz")]
            State::Crc64Xz(ref state) => !state.is_accelerated(),
            #[allow(unreachable_patterns)]
            _ => true,
        }
    }

    /// `digest_reader_parallel` with the threshold and the segment length as
    /// arguments, so tests can force both sides of the threshold and many
    /// segment sizes with small inputs. For BLAKE3, `segment_len` is a power of
    /// two of at least 1024 bytes; for the other algorithms any length above
    /// zero works.
    #[cfg_attr(not(feature = "blake3"), allow(unused_mut, unused_variables))]
    fn digest_reader_parallel_with(
        mut self,
        mut reader: impl io::Read,
        max_threads: usize,
        threshold: u64,
        segment_len: usize,
    ) -> io::Result<Digest> {
        if max_threads <= 1 || !self.splits() {
            return self.digest_reader(reader);
        }
        // The same stack reads as `digest_reader`, hashed as they arrive, so a
        // short stream makes no allocation.
        let mut consumed: u64 = 0;
        let mut stack_buffer = [0; STACK_READ_BUFFER_SIZE];
        while consumed < threshold && consumed <= STACK_READ_BUFFER_SIZE as u64 {
            match self.read_into(&mut reader, &mut stack_buffer)? {
                0 => return Ok(self.finalize()),
                count => consumed += count as u64,
            }
        }
        // Then the bytes up to the threshold are buffered unhashed: hashed
        // here if the stream ends first, split across the workers otherwise.
        // The buffer grows in `READ_BUFFER_SIZE` chunks as bytes arrive, so a
        // stream that ends within the first chunk (at most 288 to 320 KiB in
        // all) allocates as much as `digest_reader` would; a longer one holds
        // one chunk per 256 KiB buffered, at most four for the 1 MiB threshold.
        // An accelerated CRC instead hashes them as they arrive, as
        // `digest_reader` does, and splits only the rest.
        let mut prefix: Vec<Vec<u8>> = Vec::new();
        // Kept until the call returns, as before buffering was added: freed
        // here, its block would be reused, and zeroed, for the engine's first
        // segment, which measured 6 % slower at 1 MiB.
        let mut heap_buffer = None;
        if consumed < threshold && !self.buffers_prefix() {
            let heap_buffer = heap_buffer.insert(vec![0; READ_BUFFER_SIZE]);
            while consumed < threshold {
                match self.read_into(&mut reader, heap_buffer)? {
                    0 => return Ok(self.finalize()),
                    count => consumed += count as u64,
                }
            }
        }
        // Bytes filled in the last chunk; the others are full.
        let mut filled = READ_BUFFER_SIZE;
        while consumed < threshold {
            if filled == READ_BUFFER_SIZE {
                prefix.push(vec![0; READ_BUFFER_SIZE]);
                filled = 0;
            }
            let chunk = prefix.last_mut().expect("a chunk exists");
            match read_retrying(&mut reader, &mut chunk[filled..]) {
                Ok(0) => {
                    chunk.truncate(filled);
                    for chunk in &prefix {
                        self.update(chunk).map_err(UpdateError::into_io_error)?;
                    }
                    return Ok(self.finalize());
                }
                Ok(count) => {
                    filled += count;
                    consumed += count as u64;
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(chunk) = prefix.last_mut() {
            chunk.truncate(filled);
        }
        let mut reader = Prefixed {
            chunks: &prefix,
            offset: 0,
            rest: reader,
        };
        let buffer: &mut [u8] = &mut stack_buffer;
        let threads = max_threads.min(MAX_PARALLEL_THREADS);
        match self.state {
            #[cfg(feature = "blake3")]
            State::Blake3(ref mut state) => {
                blake3_parallel(state, &mut reader, buffer, threads, segment_len)?;
            }
            #[cfg(feature = "crc32")]
            State::Crc32(ref mut state) => {
                // The workers use the state's back end, chosen in `build`.
                let partial = state.partial_fn();
                combine_parallel(
                    state,
                    &mut reader,
                    threads,
                    segment_len,
                    partial,
                    cached_factor(crc32::Crc32::shift_factor, crc32::Crc32::combine),
                    crc32::Crc32::update,
                )?;
            }
            #[cfg(feature = "crc32c")]
            State::Crc32c(ref mut state) => {
                // The workers use the state's back end, chosen in `build`.
                let partial = state.partial_fn();
                combine_parallel(
                    state,
                    &mut reader,
                    threads,
                    segment_len,
                    partial,
                    cached_factor(crc32c::Crc32c::shift_factor, crc32c::Crc32c::combine),
                    crc32c::Crc32c::update,
                )?;
            }
            #[cfg(feature = "crc64-nvme")]
            State::Crc64Nvme(ref mut state) => {
                // The workers use the state's back end, chosen in `build`.
                let partial = state.partial_fn();
                combine_parallel(
                    state,
                    &mut reader,
                    threads,
                    segment_len,
                    partial,
                    cached_factor(
                        crc64_nvme::Crc64Nvme::shift_factor,
                        crc64_nvme::Crc64Nvme::combine,
                    ),
                    crc64_nvme::Crc64Nvme::update,
                )?;
            }
            #[cfg(feature = "adler32")]
            State::Adler32(ref mut state) => combine_parallel(
                state,
                &mut reader,
                threads,
                segment_len,
                adler32::Adler32::partial,
                adler32::Adler32::combine,
                adler32::Adler32::update,
            )?,
            #[cfg(feature = "crc32-cksum")]
            State::Crc32Cksum(ref mut state) => {
                crc32_cksum_parallel(state, &mut reader, threads, segment_len)?;
            }
            #[cfg(feature = "crc64-xz")]
            State::Crc64Xz(ref mut state) => {
                // The workers use the state's back end, chosen in `build`.
                let partial = state.partial_fn();
                combine_parallel(
                    state,
                    &mut reader,
                    threads,
                    segment_len,
                    partial,
                    cached_factor(crc64_xz::Crc64Xz::shift_factor, crc64_xz::Crc64Xz::combine),
                    crc64_xz::Crc64Xz::update,
                )?;
            }
            #[allow(unreachable_patterns)]
            _ => {}
        }
        Ok(self.finalize())
    }

    /// Whether this hasher's state uses an accelerated back end.
    #[cfg(test)]
    fn is_accelerated(&self) -> bool {
        match self.state {
            #[cfg(feature = "sha256")]
            State::Sha256(ref state) => state.is_accelerated(),
            #[cfg(feature = "sha224")]
            State::Sha224(ref state) => state.is_accelerated(),
            #[cfg(feature = "sha1")]
            State::Sha1(ref state) => state.is_accelerated(),
            #[cfg(feature = "crc32")]
            State::Crc32(ref state) => state.is_accelerated(),
            #[cfg(feature = "crc32c")]
            State::Crc32c(ref state) => state.is_accelerated(),
            #[cfg(feature = "sha512")]
            State::Sha512(ref state) => state.is_accelerated(),
            #[cfg(feature = "sha384")]
            State::Sha384(ref state) => state.is_accelerated(),
            #[cfg(feature = "sha512-256")]
            State::Sha512_256(ref state) => state.is_accelerated(),
            #[cfg(feature = "sha512-224")]
            State::Sha512_224(ref state) => state.is_accelerated(),
            #[cfg(feature = "crc64-nvme")]
            State::Crc64Nvme(ref state) => state.is_accelerated(),
            #[cfg(feature = "crc64-xz")]
            State::Crc64Xz(ref state) => state.is_accelerated(),
            #[cfg(feature = "blake3")]
            State::Blake3(ref state) => state.is_accelerated(),
            #[cfg(feature = "xxh3-64")]
            State::Xxh3_64(ref state) => state.is_accelerated(),
            #[cfg(feature = "xxh3-128")]
            State::Xxh3_128(ref state) => state.is_accelerated(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Whether this hasher's algorithm can be split across threads.
    fn splits(&self) -> bool {
        match self.state {
            #[cfg(feature = "blake3")]
            State::Blake3(_) => true,
            #[cfg(feature = "crc32")]
            State::Crc32(_) => true,
            #[cfg(feature = "crc32c")]
            State::Crc32c(_) => true,
            #[cfg(feature = "crc64-nvme")]
            State::Crc64Nvme(_) => true,
            #[cfg(feature = "adler32")]
            State::Adler32(_) => true,
            #[cfg(feature = "crc32-cksum")]
            State::Crc32Cksum(_) => true,
            #[cfg(feature = "crc64-xz")]
            State::Crc64Xz(_) => true,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Reads once into `buffer`, retrying interrupted reads, and feeds the
    /// bytes read to the hasher. Returns the count, 0 at EOF.
    fn read_into(&mut self, reader: &mut impl io::Read, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match reader.read(buffer) {
                Ok(0) => return Ok(0),
                Ok(count) => {
                    self.update(&buffer[..count])
                        .map_err(UpdateError::into_io_error)?;
                    return Ok(count);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

/// A reader that returns the bytes of `chunks`, in order from `offset` in
/// the first, then those of `rest`.
struct Prefixed<'a, R> {
    chunks: &'a [Vec<u8>],
    offset: usize,
    rest: R,
}

impl<R: io::Read> io::Read for Prefixed<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while let Some((first, others)) = self.chunks.split_first() {
            let available = &first[self.offset..];
            if available.is_empty() {
                self.chunks = others;
                self.offset = 0;
                continue;
            }
            let count = available.len().min(buffer.len());
            buffer[..count].copy_from_slice(&available[..count]);
            self.offset += count;
            return Ok(count);
        }
        self.rest.read(buffer)
    }
}

/// Reads once into `buffer`, retrying interrupted reads, without hashing.
/// Returns the count, 0 at EOF.
fn read_retrying(reader: &mut impl io::Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// The parallel part of `Hasher::digest_reader_parallel` for BLAKE3: reads on
/// the calling thread until the input so far is a whole number of segments,
/// then hashes every segment but the last as one aligned subtree on the
/// workers and feeds the last one to `update`. Returns at EOF.
#[cfg(feature = "blake3")]
fn blake3_parallel(
    state: &mut blake3::Blake3,
    reader: &mut impl io::Read,
    buffer: &mut [u8],
    threads: usize,
    segment_len: usize,
) -> io::Result<()> {
    const CHUNK_LEN: u64 = 1024;
    let segment = segment_len as u64;
    debug_assert!(segment >= CHUNK_LEN && segment.is_power_of_two());
    loop {
        let short = state.len() % segment;
        if short == 0 {
            break;
        }
        let want =
            usize::try_from(segment - short).map_or(buffer.len(), |want| want.min(buffer.len()));
        let count = segment::read_once(reader, &mut buffer[..want])?;
        if count == 0 {
            return Ok(());
        }
        state
            .update(&buffer[..count])
            .map_err(UpdateError::into_io_error)?;
    }
    let subtree = state.subtree_fn();
    let work = |offset: u64, bytes: &[u8]| subtree(bytes, offset / CHUNK_LEN);
    segment::run(
        reader,
        threads,
        segment_len,
        state.len(),
        &work,
        |piece| match piece {
            segment::Piece::Partial { partial, len } => state.push_subtree(partial, len),
            segment::Piece::Bytes(bytes) => state.update(bytes),
        },
    )
}

/// The parallel part of `Hasher::digest_reader_parallel` for a checksum
/// whose blocks combine: workers turn every segment but the last into its
/// `partial`, `merge` folds the partials into `state` in input order with the
/// segment length, and the last segment goes to `update`. No alignment is
/// needed, and the stream offset is unused. Returns at EOF.
#[cfg(any(
    feature = "crc32",
    feature = "crc32c",
    feature = "crc64-nvme",
    feature = "adler32",
    feature = "crc64-xz"
))]
fn combine_parallel<T, P: Send>(
    state: &mut T,
    reader: &mut impl io::Read,
    threads: usize,
    segment_len: usize,
    partial: impl Fn(&[u8]) -> P + Sync,
    mut merge: impl FnMut(&mut T, P, u64),
    update: fn(&mut T, &[u8]),
) -> io::Result<()> {
    let work = |_offset: u64, bytes: &[u8]| partial(bytes);
    segment::run(reader, threads, segment_len, 0, &work, |piece| {
        match piece {
            segment::Piece::Partial { partial, len } => merge(state, partial, len),
            segment::Piece::Bytes(bytes) => update(state, bytes),
        }
        Ok(())
    })
}

/// A CRC merge for `combine_parallel` that computes the shift factor of a
/// segment length once and reuses it while the length stays the same, so
/// each merge costs one multiplication modulo the polynomial. Every
/// dispatched segment has the same length, so the factor is computed once
/// per call.
#[cfg(any(
    feature = "crc32",
    feature = "crc32c",
    feature = "crc64-nvme",
    feature = "crc64-xz"
))]
fn cached_factor<T, P, F: Copy>(
    shift_factor: fn(u64) -> F,
    combine: fn(&mut T, P, F),
) -> impl FnMut(&mut T, P, u64) {
    let mut cache: Option<(u64, F)> = None;
    move |state, partial, len| {
        let factor = match cache {
            Some((cached_len, factor)) if cached_len == len => factor,
            _ => {
                let factor = shift_factor(len);
                cache = Some((len, factor));
                factor
            }
        };
        combine(state, partial, factor);
    }
}

/// The parallel part of `Hasher::digest_reader_parallel` for the POSIX
/// `cksum` CRC: as `combine_parallel` with `cached_factor`, except that a
/// merge also adds the segment length to the byte count, which can overflow,
/// and the update can fail for the same reason. The length octets and the
/// complement come only in `finalize`, after every segment is merged.
#[cfg(feature = "crc32-cksum")]
fn crc32_cksum_parallel(
    state: &mut crc32_cksum::Crc32Cksum,
    reader: &mut impl io::Read,
    threads: usize,
    segment_len: usize,
) -> io::Result<()> {
    use crc32_cksum::Crc32Cksum;
    let work = |_offset: u64, bytes: &[u8]| Crc32Cksum::partial(bytes);
    let mut cache: Option<(u64, u32)> = None;
    segment::run(
        reader,
        threads,
        segment_len,
        0,
        &work,
        |piece| match piece {
            segment::Piece::Partial { partial, len } => {
                let factor = match cache {
                    Some((cached_len, factor)) if cached_len == len => factor,
                    _ => {
                        let factor = Crc32Cksum::shift_factor(len);
                        cache = Some((len, factor));
                        factor
                    }
                };
                state.combine(partial, factor, len)
            }
            segment::Piece::Bytes(bytes) => state.update(bytes),
        },
    )
}

/// Hash an entire byte slice.
pub fn hash_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Digest, UpdateError> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(bytes)?;
    Ok(hasher.finalize())
}

/// Hash a stream through EOF, retrying interrupted reads.
/// An [`UpdateError`] becomes an `InvalidData` error that carries it.
///
/// Equivalent to `Hasher::new(algorithm).digest_reader(reader)`; see
/// [`Hasher::digest_reader`].
pub fn hash_reader(algorithm: Algorithm, reader: impl io::Read) -> io::Result<Digest> {
    Hasher::new(algorithm).digest_reader(reader)
}

#[cfg(test)]
mod tests {
    use super::Algorithm;

    /// Every algorithm feature in declaration order, with whether this build enables it.
    const FEATURES: [(&str, bool); 51] = [
        ("sha256", cfg!(feature = "sha256")),
        ("sha512", cfg!(feature = "sha512")),
        ("md5", cfg!(feature = "md5")),
        ("sha1", cfg!(feature = "sha1")),
        ("crc32", cfg!(feature = "crc32")),
        ("crc32c", cfg!(feature = "crc32c")),
        ("sha384", cfg!(feature = "sha384")),
        ("xxh64", cfg!(feature = "xxh64")),
        ("blake2b-512", cfg!(feature = "blake2b-512")),
        ("sha3-256", cfg!(feature = "sha3-256")),
        ("blake3", cfg!(feature = "blake3")),
        ("xxh3-64", cfg!(feature = "xxh3-64")),
        ("xxh3-128", cfg!(feature = "xxh3-128")),
        ("crc64-nvme", cfg!(feature = "crc64-nvme")),
        ("adler32", cfg!(feature = "adler32")),
        ("sha224", cfg!(feature = "sha224")),
        ("sha3-512", cfg!(feature = "sha3-512")),
        ("keccak-256", cfg!(feature = "keccak-256")),
        ("siphash-2-4", cfg!(feature = "siphash-2-4")),
        ("shake256", cfg!(feature = "shake256")),
        ("crc32-cksum", cfg!(feature = "crc32-cksum")),
        ("shake128", cfg!(feature = "shake128")),
        ("sha512-256", cfg!(feature = "sha512-256")),
        ("xxh32", cfg!(feature = "xxh32")),
        ("fnv1a-64", cfg!(feature = "fnv1a-64")),
        ("fnv1a-32", cfg!(feature = "fnv1a-32")),
        ("murmur3-x86-32", cfg!(feature = "murmur3-x86-32")),
        ("murmur3-x64-128", cfg!(feature = "murmur3-x64-128")),
        ("sm3", cfg!(feature = "sm3")),
        ("ripemd160", cfg!(feature = "ripemd160")),
        ("blake2s-256", cfg!(feature = "blake2s-256")),
        ("sha3-384", cfg!(feature = "sha3-384")),
        ("sha3-224", cfg!(feature = "sha3-224")),
        ("md4", cfg!(feature = "md4")),
        ("crc64-xz", cfg!(feature = "crc64-xz")),
        ("whirlpool", cfg!(feature = "whirlpool")),
        ("sum-bsd", cfg!(feature = "sum-bsd")),
        ("sum-sysv", cfg!(feature = "sum-sysv")),
        ("crc16-xmodem", cfg!(feature = "crc16-xmodem")),
        ("crc16-modbus", cfg!(feature = "crc16-modbus")),
        ("sha512-224", cfg!(feature = "sha512-224")),
        ("blake2sp-256", cfg!(feature = "blake2sp-256")),
        ("murmur2", cfg!(feature = "murmur2")),
        ("cityhash64", cfg!(feature = "cityhash64")),
        (
            "farmhash-fingerprint64",
            cfg!(feature = "farmhash-fingerprint64"),
        ),
        ("wyhash", cfg!(feature = "wyhash")),
        ("rapidhash-v3", cfg!(feature = "rapidhash-v3")),
        ("quickxorhash", cfg!(feature = "quickxorhash")),
        ("kt128", cfg!(feature = "kt128")),
        ("streebog-256", cfg!(feature = "streebog-256")),
        ("siphash-1-3", cfg!(feature = "siphash-1-3")),
    ];

    #[test]
    fn all_lists_exactly_the_enabled_algorithms_in_order() {
        let names = Algorithm::all()
            .iter()
            .map(|algorithm| algorithm.name())
            .collect::<Vec<_>>();
        let enabled = FEATURES
            .iter()
            .filter(|(_, enabled)| *enabled)
            .map(|(name, _)| *name)
            .collect::<Vec<_>>();
        assert_eq!(names, enabled);
    }

    /// `Hasher` was 352 bytes on 64-bit targets before the seed; storing the
    /// seed may add 8 bytes and alignment and nothing more, so a large state
    /// (such as a stored 192-byte XXH3 secret) cannot slip in unnoticed.
    #[cfg(all(
        target_pointer_width = "64",
        feature = "sha256",
        feature = "sha512",
        feature = "md5",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha384",
        feature = "xxh64",
        feature = "blake2b-512",
        feature = "sha3-256",
        feature = "blake3",
        feature = "xxh3-64",
        feature = "xxh3-128",
        feature = "crc64-nvme",
        feature = "adler32",
        feature = "sha224",
        feature = "sha3-512",
        feature = "keccak-256",
        feature = "siphash-2-4",
        feature = "shake256",
        feature = "crc32-cksum",
        feature = "shake128",
        feature = "sha512-256",
        feature = "xxh32",
        feature = "fnv1a-64",
        feature = "fnv1a-32",
        feature = "murmur3-x86-32",
        feature = "murmur3-x64-128",
        feature = "sm3",
        feature = "ripemd160",
        feature = "blake2s-256",
        feature = "sha3-384",
        feature = "sha3-224",
        feature = "md4",
        feature = "crc64-xz",
        feature = "whirlpool",
        feature = "sum-bsd",
        feature = "sum-sysv",
        feature = "crc16-xmodem",
        feature = "crc16-modbus",
        feature = "sha512-224",
        feature = "blake2sp-256",
        feature = "murmur2",
        feature = "cityhash64",
        feature = "farmhash-fingerprint64",
        feature = "wyhash",
        feature = "rapidhash-v3",
        feature = "quickxorhash",
        feature = "kt128",
        feature = "streebog-256",
        feature = "siphash-1-3",
    ))]
    #[test]
    fn hasher_size_stays_bounded() {
        let size = std::mem::size_of::<super::Hasher>();
        println!("size_of::<Hasher>() = {size}");
        assert!(size <= 368, "size_of::<Hasher>() is {size} bytes");
    }

    /// The two update errors have distinct messages, and only `InputTooLong`
    /// names the length limit; wrapped in an `io::Error` as the reader
    /// methods wrap it, the message is unchanged, the kind is `OutOfMemory`
    /// or `InvalidData`, and `get_ref` returns the `UpdateError`.
    #[test]
    fn update_error_messages() {
        use super::UpdateError;
        assert_eq!(
            UpdateError::InputTooLong.to_string(),
            "input exceeds the algorithm's message length limit"
        );
        assert_eq!(
            UpdateError::OutOfMemory.to_string(),
            "not enough memory to buffer the input"
        );
        for (update, kind) in [
            (UpdateError::OutOfMemory, std::io::ErrorKind::OutOfMemory),
            (UpdateError::InputTooLong, std::io::ErrorKind::InvalidData),
        ] {
            let error = update.into_io_error();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), update.to_string());
            let inner = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<UpdateError>());
            assert_eq!(inner, Some(&update));
        }
    }

    /// A reader over a pattern input that returns at most `limit` bytes per
    /// read and records the length of every buffer it is offered.
    struct RecordingReader {
        remaining: usize,
        limit: usize,
        offered: Vec<usize>,
    }

    impl std::io::Read for RecordingReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.offered.push(buffer.len());
            let count = buffer.len().min(self.limit).min(self.remaining);
            for (index, byte) in buffer[..count].iter_mut().enumerate() {
                *byte = (index % 251) as u8;
            }
            self.remaining -= count;
            Ok(count)
        }
    }

    /// The buffer lengths `digest_reader` offers for `len` bytes read at most
    /// `limit` at a time.
    fn offered_buffers(len: usize, limit: usize) -> Vec<usize> {
        let mut reader = RecordingReader {
            remaining: len,
            limit,
            offered: Vec::new(),
        };
        if let Some(&algorithm) = Algorithm::all().first() {
            super::Hasher::new(algorithm)
                .digest_reader(&mut reader)
                .unwrap();
        }
        reader.offered
    }

    #[test]
    fn digest_reader_switches_to_the_heap_buffer_after_the_stack_buffer() {
        if Algorithm::all().is_empty() {
            return;
        }
        let stack = super::STACK_READ_BUFFER_SIZE;
        let heap = super::READ_BUFFER_SIZE;
        assert_eq!((stack, heap), (32 * 1024, 256 * 1024));
        // Up to the stack size, every read goes to the stack buffer: no allocation.
        for len in [0, 1, stack - 1, stack] {
            for limit in [13, stack, usize::MAX] {
                let offered = offered_buffers(len, limit);
                assert!(offered.iter().all(|&size| size == stack), "{len}, {limit}");
            }
        }
        // A reader that fills each buffer: two stack reads consume more than
        // the stack size, then the heap buffer takes over.
        assert_eq!(offered_buffers(stack + 1, usize::MAX), [stack, stack, heap]);
        assert_eq!(offered_buffers(2 * stack, usize::MAX), [stack, stack, heap]);
        assert_eq!(
            offered_buffers(2 * stack + heap + 1, usize::MAX),
            [stack, stack, heap, heap, heap]
        );
        // A short reader switches after the first read that passes the stack size.
        let offered = offered_buffers(3 * stack, 13);
        let stack_reads = stack / 13 + 1;
        assert!(offered[..stack_reads].iter().all(|&size| size == stack));
        assert!(offered[stack_reads..].iter().all(|&size| size == heap));
    }

    #[test]
    fn names_are_unique_and_round_trip_through_all() {
        let all = Algorithm::all();
        for (index, algorithm) in all.iter().enumerate() {
            let name = algorithm.name();
            assert!(!name.is_empty());
            assert_eq!(name, name.to_ascii_lowercase());
            assert_eq!(
                all.iter().position(|other| other.name() == name),
                Some(index),
                "{name}"
            );
        }
    }

    #[test]
    fn supports_parallel_lists_exactly_the_splittable_algorithms() {
        let splittable = [
            "blake3",
            "crc32",
            "crc32c",
            "crc64-nvme",
            "adler32",
            "crc32-cksum",
            "crc64-xz",
        ];
        for &algorithm in Algorithm::all() {
            assert_eq!(
                algorithm.supports_parallel(),
                splittable.contains(&algorithm.name()),
                "{}",
                algorithm.name()
            );
        }
    }

    /// Without an explicit request no hasher selects an accelerated back
    /// end, so no `unsafe` block runs; with one, a hasher selects it exactly
    /// when `Algorithm::accelerated` says it is usable.
    #[test]
    fn default_execution_selects_the_portable_code() {
        use super::{Execution, Hasher, Params};
        assert_eq!(Execution::default(), Execution::new());
        assert!(!Execution::default().get_simd());
        assert!(Execution::new().simd(true).get_simd());
        assert!(!Execution::new().simd(true).simd(false).get_simd());
        let params = Params::new();
        for &algorithm in Algorithm::all() {
            let name = algorithm.name();
            assert!(!Hasher::new(algorithm).is_accelerated(), "{name}");
            let with_params = Hasher::with_params(algorithm, &params).unwrap();
            assert!(!with_params.is_accelerated(), "{name}");
            let default =
                Hasher::with_execution(algorithm, &params, &Execution::default()).unwrap();
            assert!(!default.is_accelerated(), "{name}");
            let simd =
                Hasher::with_execution(algorithm, &params, &Execution::new().simd(true)).unwrap();
            assert_eq!(simd.is_accelerated(), algorithm.accelerated(), "{name}");
        }
    }

    /// The algorithms with an AArch64 back end: SHA-256, SHA-224 and SHA-1
    /// with the SHA-2 instructions, CRC-32 and CRC-32C with the CRC32 ones,
    /// SHA-512, SHA-384, SHA-512/256 and SHA-512/224 with the ARMv8.2
    /// SHA-512 ones, CRC-64/NVME and CRC-64/XZ with the PMULL carry-less
    /// multiply, and BLAKE3, XXH3-64 and XXH3-128 with NEON.
    const AARCH64_BACK_ENDS: [&str; 14] = [
        "sha256",
        "sha224",
        "sha1",
        "crc32",
        "crc32c",
        "sha512",
        "sha384",
        "sha512-256",
        "sha512-224",
        "crc64-nvme",
        "crc64-xz",
        "blake3",
        "xxh3-64",
        "xxh3-128",
    ];

    /// Apple silicon always has the ARMv8 SHA-2 (with SHA-1) and CRC32
    /// extensions, the AES and PMULL ones, NEON, and, from the M1 on, the ARMv8.2
    /// SHA-512 one, so
    /// on it a `simd` build must report and select every AArch64 back end;
    /// this cannot pass vacuously.
    #[cfg(all(target_os = "macos", target_arch = "aarch64", feature = "simd"))]
    #[test]
    fn apple_silicon_selects_the_aarch64_back_ends() {
        use super::{Execution, Hasher, Params};
        let mut checked = 0;
        for &algorithm in Algorithm::all() {
            if !AARCH64_BACK_ENDS.contains(&algorithm.name()) {
                continue;
            }
            assert!(algorithm.accelerated(), "{}", algorithm.name());
            let hasher =
                Hasher::with_execution(algorithm, &Params::new(), &Execution::new().simd(true))
                    .unwrap();
            assert!(hasher.is_accelerated(), "{}", algorithm.name());
            checked += 1;
        }
        let expected = usize::from(cfg!(feature = "sha256"))
            + usize::from(cfg!(feature = "sha224"))
            + usize::from(cfg!(feature = "sha1"))
            + usize::from(cfg!(feature = "crc32"))
            + usize::from(cfg!(feature = "crc32c"))
            + usize::from(cfg!(feature = "sha512"))
            + usize::from(cfg!(feature = "sha384"))
            + usize::from(cfg!(feature = "sha512-256"))
            + usize::from(cfg!(feature = "sha512-224"))
            + usize::from(cfg!(feature = "crc64-nvme"))
            + usize::from(cfg!(feature = "crc64-xz"))
            + usize::from(cfg!(feature = "blake3"))
            + usize::from(cfg!(feature = "xxh3-64"))
            + usize::from(cfg!(feature = "xxh3-128"));
        assert_eq!(checked, expected);
    }

    #[test]
    fn with_execution_checks_params_like_with_params() {
        use super::{Execution, Hasher, Params};
        for params in [
            Params::new().seed(1),
            Params::new().key(&[7; 16]),
            Params::new().key(&[7; 15]),
            Params::new().output_length(32),
            Params::new().output_length(0),
            Params::new().output_length(65_537),
            Params::new().seed0(2),
            Params::new().seed(1).seed0(2),
        ] {
            for &algorithm in Algorithm::all() {
                for execution in [Execution::new(), Execution::new().simd(true)] {
                    assert_eq!(
                        Hasher::with_execution(algorithm, &params, &execution).err(),
                        Hasher::with_params(algorithm, &params).err(),
                        "{}",
                        algorithm.name()
                    );
                }
            }
        }
    }

    /// The `Debug` output of a `Params` names the key's length but never its bytes.
    #[test]
    fn params_debug_redacts_the_key() {
        use super::Params;
        assert_eq!(
            format!("{:?}", Params::new()),
            "Params { seed: None, key: None, output_length: None, seed0: None }"
        );
        let key = [0xa5, 0x5a, 0x3c, 0xc3, 0x0f, 0xf0, 0x99, 0x66];
        let mut key16 = [0; 16];
        key16[..8].copy_from_slice(&key);
        key16[8..].copy_from_slice(&key);
        let params = Params::new().seed(3).key(&key16);
        let text = format!("{params:?}");
        assert_eq!(
            text,
            "Params { seed: Some(3), key: Some(<16 bytes redacted>), output_length: None, seed0: None }"
        );
        let pretty = format!("{params:#?}");
        for rendered in [&text, &pretty] {
            for byte in key {
                for form in [
                    format!("{byte}"),
                    format!("{byte:02x}"),
                    format!("{byte:02X}"),
                ] {
                    assert!(!rendered.contains(&form), "{rendered} shows {form}");
                }
            }
        }
        assert_eq!(
            format!("{:?}", Params::new().key(&[])),
            "Params { seed: None, key: Some(<0 bytes redacted>), output_length: None, seed0: None }"
        );
        assert_eq!(
            format!("{:?}", Params::new().output_length(32)),
            "Params { seed: None, key: None, output_length: Some(32), seed0: None }"
        );
        assert_eq!(
            format!("{:?}", Params::new().seed(1).seed0(2)),
            "Params { seed: Some(1), key: None, output_length: None, seed0: Some(2) }"
        );
    }

    #[test]
    fn params_equality_compares_every_parameter() {
        use super::Params;
        let key = (0..16).collect::<Vec<u8>>();
        assert_eq!(Params::new(), Params::default());
        assert_eq!(Params::new().key(&key), Params::new().key(&key));
        assert_eq!(
            Params::new().seed(1).key(&key),
            Params::new().key(&key).seed(1)
        );
        assert_ne!(Params::new(), Params::new().key(&key));
        assert_ne!(Params::new().key(&[]), Params::new());
        assert_ne!(Params::new().key(&key), Params::new().key(&key[..15]));
        assert_ne!(Params::new().key(&key).seed(1), Params::new().key(&key));
        assert_ne!(
            Params::new().seed(1).key(&key),
            Params::new().seed(2).key(&key)
        );
        assert_eq!(Params::new().seed0(3), Params::new().seed0(3));
        assert_ne!(Params::new().seed(1).seed0(3), Params::new().seed(1));
        assert_ne!(Params::new().seed0(3), Params::new().seed0(4));
        assert_ne!(Params::new().seed0(3), Params::new().seed(3));
        // A difference in the first, a middle or the last byte.
        for index in [0, 7, 15] {
            let mut other = key.clone();
            other[index] ^= 0x80;
            assert_ne!(
                Params::new().key(&key),
                Params::new().key(&other),
                "{index}"
            );
        }
        // A key set twice keeps the last value.
        assert_eq!(
            Params::new().key(&[1; 16]).key(&key),
            Params::new().key(&key)
        );
        assert_eq!(Params::new().key(&key).get_key(), Some(&key[..]));
        assert_eq!(Params::new().get_key(), None);
        // The output length takes part in the comparison.
        assert_ne!(Params::new(), Params::new().output_length(64));
        assert_ne!(
            Params::new().key(&key).output_length(32),
            Params::new().key(&key).output_length(33)
        );
        assert_eq!(
            Params::new().output_length(1).output_length(32),
            Params::new().output_length(32)
        );
        assert_eq!(
            Params::new().output_length(32).get_output_length(),
            Some(32)
        );
        assert_eq!(Params::new().get_output_length(), None);
    }

    #[test]
    fn constant_time_eq_matches_slice_equality() {
        let cases: [(&[u8], &[u8]); 6] = [
            (b"", b""),
            (b"a", b"a"),
            (b"a", b"b"),
            (b"ab", b"a"),
            (b"abcdefgh", b"abcdefgh"),
            (b"abcdefgh", b"abcdefgx"),
        ];
        for (left, right) in cases {
            assert_eq!(super::constant_time_eq(left, right), left == right);
            assert_eq!(super::constant_time_eq(right, left), left == right);
        }
    }

    /// The algorithms with an x86-64 back end: CRC-32, CRC-64/NVME and
    /// CRC-64/XZ with the PCLMULQDQ carry-less multiply, CRC-32C with the
    /// SSE4.2 CRC32 instruction, and XXH3-64 and XXH3-128 with SSE2.
    const X86_64_BACK_ENDS: [&str; 7] = [
        "blake3",
        "crc32",
        "crc32c",
        "crc64-nvme",
        "crc64-xz",
        "xxh3-64",
        "xxh3-128",
    ];

    /// Only the algorithms with a back end on this architecture (AArch64 or
    /// x86-64; none elsewhere) can be accelerated, only with `simd`; on
    /// Apple silicon with `simd` every AArch64 one is, and on x86-64 with
    /// `simd` the BLAKE3 and XXH3 back ends always are, because SSE2 is
    /// baseline there.
    #[test]
    fn only_the_back_ends_of_this_architecture_can_be_accelerated() {
        assert_eq!(super::simd_compiled(), cfg!(feature = "simd"));
        let accelerated = Algorithm::all()
            .iter()
            .filter(|algorithm| algorithm.accelerated())
            .map(|algorithm| algorithm.name())
            .collect::<Vec<_>>();
        let back_ends: &[&str] = if cfg!(target_arch = "aarch64") {
            &AARCH64_BACK_ENDS
        } else if cfg!(target_arch = "x86_64") {
            &X86_64_BACK_ENDS
        } else {
            &[]
        };
        if !super::simd_compiled() || back_ends.is_empty() {
            assert_eq!(accelerated, [""; 0]);
        }
        for name in &accelerated {
            assert!(back_ends.contains(name), "{name}");
        }
        if cfg!(all(
            target_os = "macos",
            target_arch = "aarch64",
            feature = "simd"
        )) {
            let compiled = Algorithm::all()
                .iter()
                .map(|algorithm| algorithm.name())
                .filter(|name| AARCH64_BACK_ENDS.contains(name))
                .collect::<Vec<_>>();
            assert_eq!(accelerated, compiled);
        }
        if cfg!(all(target_arch = "x86_64", feature = "simd")) {
            for name in ["blake3", "xxh3-64", "xxh3-128"] {
                let compiled = Algorithm::all()
                    .iter()
                    .any(|algorithm| algorithm.name() == name);
                assert_eq!(accelerated.contains(&name), compiled, "{name}");
            }
        }
    }

    #[cfg(any(
        feature = "blake3",
        feature = "crc32",
        feature = "crc32c",
        feature = "crc64-nvme",
        feature = "adler32",
        feature = "crc32-cksum",
        feature = "crc64-xz"
    ))]
    mod parallel {
        use super::super::{Algorithm, Hasher, hash_bytes, segment};
        use std::io::{self, Read};

        fn pattern(len: usize) -> Vec<u8> {
            (0..len).map(|index| (index % 251) as u8).collect()
        }

        /// Returns at most `step` bytes per read and, if `interrupt`, an
        /// `Interrupted` error before every other read; fails with `fail_at`
        /// once that many bytes have been returned.
        struct TestReader<'a> {
            data: &'a [u8],
            step: usize,
            interrupt: bool,
            interrupted: bool,
            fail_at: Option<usize>,
            pos: usize,
        }

        impl<'a> TestReader<'a> {
            fn new(data: &'a [u8], step: usize) -> Self {
                Self {
                    data,
                    step,
                    interrupt: false,
                    interrupted: false,
                    fail_at: None,
                    pos: 0,
                }
            }
        }

        impl Read for TestReader<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.interrupt {
                    self.interrupted = !self.interrupted;
                    if self.interrupted {
                        return Err(io::Error::from(io::ErrorKind::Interrupted));
                    }
                }
                let mut end = self.data.len();
                if let Some(fail_at) = self.fail_at {
                    if self.pos >= fail_at {
                        return Err(io::Error::other("test failure"));
                    }
                    end = end.min(fail_at);
                }
                let count = buffer.len().min(self.step).min(end - self.pos);
                buffer[..count].copy_from_slice(&self.data[self.pos..self.pos + count]);
                self.pos += count;
                Ok(count)
            }
        }

        #[cfg(feature = "blake3")]
        /// The digest of `input` with `input[..prior]` given to `update` and
        /// the rest read through the parallel path.
        fn parallel(
            input: &[u8],
            prior: usize,
            reader_step: usize,
            threads: usize,
            threshold: u64,
            segment_len: usize,
        ) -> String {
            let mut hasher = Hasher::new(Algorithm::Blake3);
            hasher.update(&input[..prior]).unwrap();
            let reader = TestReader::new(&input[prior..], reader_step);
            hasher
                .digest_reader_parallel_with(reader, threads, threshold, segment_len)
                .unwrap()
                .to_hex()
        }

        #[cfg(feature = "blake3")]
        fn expected(input: &[u8]) -> String {
            hash_bytes(Algorithm::Blake3, input).unwrap().to_hex()
        }

        #[cfg(feature = "blake3")]
        fn lengths(segment: usize) -> Vec<usize> {
            let mut lengths = vec![
                0,
                1,
                1023,
                1024,
                1025,
                segment - 1,
                segment,
                segment + 1,
                2 * segment,
                3 * segment,
                3 * segment + 1,
                4 * segment,
            ];
            lengths.sort_unstable();
            lengths.dedup();
            lengths
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn digest_matches_for_every_segment_threshold_and_thread_count() {
            for segment in [1024, 2048, 4096, 65536] {
                for len in lengths(segment) {
                    let input = pattern(len);
                    let want = expected(&input);
                    for threshold in [0, 1, 5000, len as u64 + 1] {
                        for threads in [2, 3, 8] {
                            for step in [usize::MAX, 4097] {
                                assert_eq!(
                                    parallel(&input, 0, step, threads, threshold, segment),
                                    want,
                                    "segment {segment}, len {len}, threshold {threshold}, \
                                     threads {threads}, step {step}"
                                );
                            }
                        }
                    }
                }
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn digest_matches_for_awkward_reads_and_prior_updates() {
            for segment in [1024, 4096] {
                for len in lengths(segment) {
                    for prior in [0, 1, 1024, 1500] {
                        let input = pattern(prior + len);
                        let want = expected(&input);
                        for step in [1, 7, 1000, 4097, usize::MAX] {
                            for threshold in [0, 5000] {
                                assert_eq!(
                                    parallel(&input, prior, step, 3, threshold, segment),
                                    want,
                                    "segment {segment}, len {len}, prior {prior}, step {step}, \
                                     threshold {threshold}"
                                );
                            }
                        }
                    }
                }
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn digest_matches_on_a_200_kib_input() {
            let input = pattern(200 * 1024 + 17);
            let want = expected(&input);
            for segment in [1024, 4096, 65536] {
                for (threads, prior) in [(2, 0), (8, 1500)] {
                    for step in [1000, usize::MAX] {
                        assert_eq!(
                            parallel(&input, prior, step, threads, 5000, segment),
                            want,
                            "segment {segment}, threads {threads}, step {step}"
                        );
                    }
                }
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn interrupted_reads_are_retried() {
            let input = pattern(10 * 1024 + 3);
            for threshold in [0, 3000] {
                let mut reader = TestReader::new(&input, 999);
                reader.interrupt = true;
                let digest = Hasher::new(Algorithm::Blake3)
                    .digest_reader_parallel_with(reader, 4, threshold, 1024)
                    .unwrap();
                assert_eq!(digest.to_hex(), expected(&input));
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn read_errors_are_returned_before_and_during_the_engine() {
            let input = pattern(20 * 1024);
            // Before the threshold, mid-segment, at segment boundaries, last segment.
            for fail_at in [0, 100, 4999, 5000, 6000, 8192, 9000, 12288, 20 * 1024 - 1] {
                for step in [1, 1000, usize::MAX] {
                    let mut reader = TestReader::new(&input, step);
                    reader.fail_at = Some(fail_at);
                    let error = Hasher::new(Algorithm::Blake3)
                        .digest_reader_parallel_with(reader, 3, 5000, 4096)
                        .unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::Other, "{fail_at}");
                    assert_eq!(error.to_string(), "test failure", "{fail_at}");
                }
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn no_thread_is_spawned_below_the_threshold() {
            let input = pattern(5000);
            for len in [0, 1, 4999, 5000] {
                let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                let digest = Hasher::new(Algorithm::Blake3)
                    .digest_reader_parallel_with(&input[..len], 4, 5000, 1024)
                    .unwrap();
                assert_eq!(digest.to_hex(), expected(&input[..len]));
                let after = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                assert_eq!(after, before, "{len}");
            }
            // Input past the threshold and the next segment boundary reaches the engine.
            let input = pattern(8000);
            let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
            let digest = Hasher::new(Algorithm::Blake3)
                .digest_reader_parallel_with(TestReader::new(&input, 1000), 4, 5000, 1024)
                .unwrap();
            assert_eq!(digest.to_hex(), expected(&input));
            // Two segments are handed out, so one or two workers are spawned.
            let spawned = segment::SPAWN_ATTEMPTS.with(|count| count.get()) - before;
            assert!((1..=2).contains(&spawned), "{spawned}");
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn zero_or_one_thread_is_digest_reader() {
            let input = pattern(9000);
            for threads in [0, 1] {
                let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                let digest = Hasher::new(Algorithm::Blake3)
                    .digest_reader_parallel_with(&input[..], threads, 0, 1024)
                    .unwrap();
                assert_eq!(digest.to_hex(), expected(&input));
                assert_eq!(segment::SPAWN_ATTEMPTS.with(|count| count.get()), before);
            }
        }

        #[test]
        fn algorithms_without_parallel_support_read_sequentially() {
            let input = pattern(9000);
            for &algorithm in Algorithm::all() {
                if algorithm.supports_parallel() {
                    continue;
                }
                let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                let digest = Hasher::new(algorithm)
                    .digest_reader_parallel_with(&input[..], 4, 0, 1024)
                    .unwrap();
                let sequential = Hasher::new(algorithm).digest_reader(&input[..]).unwrap();
                assert_eq!(digest, sequential, "{}", algorithm.name());
                assert_eq!(segment::SPAWN_ATTEMPTS.with(|count| count.get()), before);
            }
        }

        #[cfg(feature = "blake3")]
        /// Yields 3000 pattern bytes, `Ok(0)`, then 3000 more; counts reads
        /// after the first `Ok(0)`.
        struct NonStickyEof {
            given: usize,
            eof_seen: bool,
            reads_after_eof: usize,
        }

        #[cfg(feature = "blake3")]
        impl Read for NonStickyEof {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.eof_seen {
                    self.reads_after_eof += 1;
                }
                let end = if self.given < 3000 { 3000 } else { 6000 };
                if self.given == 3000 && !self.eof_seen || self.given == 6000 {
                    self.eof_seen = true;
                    return Ok(0);
                }
                let count = buffer.len().min(end - self.given);
                for (index, byte) in buffer[..count].iter_mut().enumerate() {
                    *byte = ((self.given + index) % 251) as u8;
                }
                self.given += count;
                Ok(count)
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn the_first_eof_ends_the_stream_as_in_digest_reader() {
            let want = expected(&pattern(3000));
            let mut reader = NonStickyEof {
                given: 0,
                eof_seen: false,
                reads_after_eof: 0,
            };
            let sequential = Hasher::new(Algorithm::Blake3)
                .digest_reader(&mut reader)
                .unwrap();
            assert_eq!(sequential.to_hex(), want);
            for threads in [2, 3] {
                for threshold in [0, 1000] {
                    let mut reader = NonStickyEof {
                        given: 0,
                        eof_seen: false,
                        reads_after_eof: 0,
                    };
                    let digest = Hasher::new(Algorithm::Blake3)
                        .digest_reader_parallel_with(&mut reader, threads, threshold, 1024)
                        .unwrap();
                    assert_eq!(digest.to_hex(), want);
                    assert_eq!(reader.reads_after_eof, 0);
                }
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn a_stream_ending_on_the_first_segment_boundary_spawns_no_thread() {
            // 1000-byte reads pass the 5000-byte threshold at 5000, the hasher
            // aligns to 5120, and the engine's first segment ends at 6144.
            for (len, spawns) in [(6143, 0), (6144, 0), (6145, 1)] {
                let input = pattern(len);
                let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                let digest = Hasher::new(Algorithm::Blake3)
                    .digest_reader_parallel_with(TestReader::new(&input, 1000), 4, 5000, 1024)
                    .unwrap();
                assert_eq!(digest.to_hex(), expected(&input));
                let after = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                assert_eq!(after - before, spawns, "{len}");
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn huge_thread_counts_are_capped() {
            let input = pattern(100 * 1024 + 1);
            let want = expected(&input);
            for threads in [65, 1000, usize::MAX] {
                let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                let digest = Hasher::new(Algorithm::Blake3)
                    .digest_reader_parallel_with(&input[..], threads, 0, 1024)
                    .unwrap();
                assert_eq!(digest.to_hex(), want, "{threads}");
                let spawned = segment::SPAWN_ATTEMPTS.with(|count| count.get()) - before;
                assert!(spawned <= super::super::MAX_PARALLEL_THREADS, "{spawned}");
            }
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn a_length_overflow_in_the_engine_is_invalid_data() {
            use super::super::{State, blake3::Blake3};
            let segment = 1024;
            let input = pattern(3 * segment + 1);
            let hasher = Hasher {
                state: State::Blake3(Box::new(Blake3::with_len(
                    0u64.wrapping_sub(2 * segment as u64),
                ))),
            };
            let error = hasher
                .digest_reader_parallel_with(&input[..], 4, 0, segment)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }

        #[cfg(feature = "blake3")]
        const VECTORS: &str = include_str!("../../../tests/vectors/blake3/test_vectors.json");
        #[cfg(feature = "blake3")]
        const REFERENCE_LENGTHS: &str =
            include_str!("../../../tests/vectors/blake3/reference-lengths.tsv");

        #[cfg(feature = "blake3")]
        #[test]
        fn official_vectors_through_small_segments() {
            // Each case is an `"input_len": N,` line followed by a `"hash": "<hex>",`
            // line; the hash mode digest is the first 64 hex digits.
            let mut lines = VECTORS.lines().map(str::trim);
            let mut cases = 0;
            while let Some(line) = lines.next() {
                let Some(len) = line.strip_prefix("\"input_len\": ") else {
                    continue;
                };
                let len: usize = len.trim_end_matches(',').parse().unwrap();
                let hash = lines.next().unwrap().strip_prefix("\"hash\": \"").unwrap();
                let input = pattern(len);
                for (segment, threads) in [(1024, 3), (2048, 2), (4096, 8)] {
                    assert_eq!(
                        parallel(&input, 0, usize::MAX, threads, 0, segment),
                        hash[..64],
                        "input_len {len}, segment {segment}"
                    );
                }
                cases += 1;
            }
            assert_eq!(cases, 35);
        }

        #[cfg(feature = "blake3")]
        #[test]
        fn reference_lengths_through_small_segments() {
            let input = pattern(4160);
            let mut cases = 0;
            for line in REFERENCE_LENGTHS
                .lines()
                .filter(|line| !line.starts_with('#'))
            {
                let (len, hash) = line.split_once('\t').unwrap();
                let len: usize = len.parse().unwrap();
                assert_eq!(
                    parallel(&input[..len], 0, usize::MAX, 3, 0, 1024),
                    hash,
                    "{len}"
                );
                cases += 1;
            }
            assert_eq!(cases, 4161);
        }

        /// With `Execution::simd`, the workers hash their subtrees and the
        /// calling thread the rest with the NEON back end where it is usable;
        /// the digest equals the portable one for small segments (one chunk
        /// and up, so groups of four and the portable fallback both run),
        /// threshold 0, prior updates and several thread counts.
        #[cfg(feature = "blake3")]
        #[test]
        fn blake3_simd_subtrees_match_the_portable_digest() {
            use super::super::{Execution, Params};
            let simd = || {
                Hasher::with_execution(
                    Algorithm::Blake3,
                    &Params::new(),
                    &Execution::new().simd(true),
                )
                .unwrap()
            };
            assert_eq!(simd().is_accelerated(), Algorithm::Blake3.accelerated());
            let input = random(70_000);
            for len in [0, 1, 4096, 4097, 8192, 8193, 16_385, 65_536, 65_537, 70_000] {
                let want = expected(&input[..len]);
                for segment in [1024, 2048, 4096, 8192, 16_384] {
                    for (threads, prior) in [(2, 0), (3, 1500), (4, 4096), (9, 0)] {
                        let prior = prior.min(len);
                        let mut hasher = simd();
                        hasher.update(&input[..prior]).unwrap();
                        let reader = TestReader::new(&input[prior..len], 5000);
                        let digest = hasher
                            .digest_reader_parallel_with(reader, threads, 0, segment)
                            .unwrap();
                        assert_eq!(
                            digest.to_hex(),
                            want,
                            "len {len}, segment {segment}, threads {threads}, prior {prior}"
                        );
                    }
                }
            }
        }

        /// Every splittable algorithm in this build.
        fn splittable() -> Vec<Algorithm> {
            Algorithm::all()
                .iter()
                .copied()
                .filter(|algorithm| algorithm.supports_parallel())
                .collect()
        }

        /// A threshold past the stack buffer, so the bytes between the two are
        /// buffered unhashed: at EOF before the threshold they are hashed on
        /// the calling thread, past it they are split with the rest. Lengths
        /// around the stack buffer, the threshold and a partial segment after
        /// it, short reads, a prior update that leaves BLAKE3 unaligned, and
        /// both back ends.
        #[test]
        fn digests_match_with_the_threshold_past_the_stack_buffer() {
            let stack = super::super::STACK_READ_BUFFER_SIZE;
            let segment = 4096;
            let chunk = super::super::READ_BUFFER_SIZE;
            // The stack phase hashes 32 to 64 KiB, so these buffer one chunk,
            // three and four.
            let mut case = 0;
            for threshold in [3 * stack + 5000, 2 * chunk + 70_000, 3 * chunk + 70_000] {
                let input = pattern(1500 + threshold + 3 * segment + 100);
                for algorithm in splittable() {
                    for simd in [false, true] {
                        let execution = super::super::Execution::new().simd(simd);
                        for len in [
                            0,
                            stack - 1,
                            stack,
                            stack + 1,
                            stack + 7000,
                            threshold - 1,
                            threshold,
                            threshold + 1,
                            threshold + segment + 100,
                            threshold + 3 * segment + 100,
                        ] {
                            for prior in [0, 1500] {
                                let want = expected_for(algorithm, &input[..prior + len]);
                                for step in [1000, 4097, usize::MAX] {
                                    let mut hasher = Hasher::with_execution(
                                        algorithm,
                                        &super::super::Params::new(),
                                        &execution,
                                    )
                                    .unwrap();
                                    hasher.update(&input[..prior]).unwrap();
                                    let reader = TestReader::new(&input[prior..prior + len], step);
                                    // The eager path may read the whole input
                                    // in one 256 KiB read, leaving none to split.
                                    let buffers = hasher.buffers_prefix();
                                    let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                                    // Every thread count meets every length.
                                    let threads = [2, 3, 5][case % 3];
                                    case += 1;
                                    let digest = hasher
                                        .digest_reader_parallel_with(
                                            reader,
                                            threads,
                                            threshold as u64,
                                            segment,
                                        )
                                        .unwrap();
                                    let spawned =
                                        segment::SPAWN_ATTEMPTS.with(|count| count.get()) - before;
                                    let context = format!(
                                        "{}: threshold {threshold}, simd {simd}, len {len}, \
                                         prior {prior}, step {step}, threads {threads}",
                                        algorithm.name()
                                    );
                                    assert_eq!(digest.to_hex(), want, "{context}");
                                    if len < threshold {
                                        assert_eq!(spawned, 0, "{context}");
                                    }
                                    if buffers && len > threshold + 2 * segment {
                                        assert!(spawned >= 1, "{context}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        /// Only a CRC with its back end selected hashes the bytes before the
        /// threshold as they arrive; every other state buffers them.
        #[test]
        fn only_accelerated_crcs_hash_the_prefix_as_it_arrives() {
            for algorithm in splittable() {
                for simd in [false, true] {
                    let hasher = Hasher::with_execution(
                        algorithm,
                        &super::super::Params::new(),
                        &super::super::Execution::new().simd(simd),
                    )
                    .unwrap();
                    let crc = matches!(
                        algorithm.name(),
                        "crc32" | "crc32c" | "crc64-nvme" | "crc64-xz"
                    );
                    assert_eq!(
                        hasher.buffers_prefix(),
                        !(crc && hasher.is_accelerated()),
                        "{}, simd {simd}",
                        algorithm.name()
                    );
                }
            }
        }

        /// A reader error in the buffered phase, past the stack buffer and
        /// before the threshold, is returned unchanged.
        #[test]
        fn read_errors_in_the_buffered_phase_are_returned() {
            let stack = super::super::STACK_READ_BUFFER_SIZE;
            let threshold = 3 * stack + 5000;
            let input = pattern(threshold + 10_000);
            for algorithm in splittable() {
                // Past even two full stack reads (64 KiB), so every step size
                // reaches the buffered phase.
                for fail_at in [2 * stack + 1, 2 * stack + 4097, threshold - 1] {
                    for step in [1000, 4097, usize::MAX] {
                        let mut reader = TestReader::new(&input, step);
                        reader.fail_at = Some(fail_at);
                        let hasher = Hasher::new(algorithm);
                        assert!(hasher.buffers_prefix());
                        let error = hasher
                            .digest_reader_parallel_with(reader, 3, threshold as u64, 4096)
                            .unwrap_err();
                        let context =
                            format!("{}: fail_at {fail_at}, step {step}", algorithm.name());
                        assert_eq!(error.kind(), io::ErrorKind::Other, "{context}");
                        assert_eq!(error.to_string(), "test failure", "{context}");
                    }
                }
            }
        }

        /// Returns `data` in reads of at most `step` bytes, with one `Ok(0)`
        /// at `eof_at` before the rest, and counts the reads after it.
        struct EofOnce<'a> {
            data: &'a [u8],
            step: usize,
            eof_at: usize,
            pos: usize,
            eof_given: bool,
            reads_after_eof: usize,
        }

        impl Read for EofOnce<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.eof_given {
                    self.reads_after_eof += 1;
                } else if self.pos == self.eof_at {
                    self.eof_given = true;
                    return Ok(0);
                }
                let end = if self.eof_given {
                    self.data.len()
                } else {
                    self.eof_at
                };
                let count = buffer.len().min(self.step).min(end - self.pos);
                buffer[..count].copy_from_slice(&self.data[self.pos..self.pos + count]);
                self.pos += count;
                Ok(count)
            }
        }

        /// The first `Ok(0)` ends the stream in the buffered phase and after
        /// it, when the engine reads through `Prefixed`: nothing is read
        /// after it, and the digest covers only the bytes before it.
        #[test]
        fn the_first_eof_ends_the_stream_in_the_buffered_phase() {
            let stack = super::super::STACK_READ_BUFFER_SIZE;
            let segment = 4096;
            let threshold = 3 * stack + 5000;
            let input = pattern(threshold + 4 * segment);
            for algorithm in splittable() {
                for simd in [false, true] {
                    let execution = super::super::Execution::new().simd(simd);
                    for eof_at in [2 * stack + 1, threshold - 1, threshold + segment + 100] {
                        for step in [1000, 4097, usize::MAX] {
                            let mut reader = EofOnce {
                                data: &input,
                                step,
                                eof_at,
                                pos: 0,
                                eof_given: false,
                                reads_after_eof: 0,
                            };
                            let digest = Hasher::with_execution(
                                algorithm,
                                &super::super::Params::new(),
                                &execution,
                            )
                            .unwrap()
                            .digest_reader_parallel_with(&mut reader, 3, threshold as u64, segment)
                            .unwrap();
                            let context = format!(
                                "{}: simd {simd}, eof_at {eof_at}, step {step}",
                                algorithm.name()
                            );
                            assert!(reader.eof_given, "{context}");
                            assert_eq!(reader.reads_after_eof, 0, "{context}");
                            assert_eq!(
                                digest.to_hex(),
                                expected_for(algorithm, &input[..eof_at]),
                                "{context}"
                            );
                        }
                    }
                }
            }
        }

        /// A length overflow while the buffered bytes are hashed at EOF, and
        /// while they pass through `Prefixed` into the engine, is
        /// `InvalidData`.
        #[cfg(feature = "blake3")]
        #[test]
        fn a_length_overflow_on_the_buffered_paths_is_invalid_data() {
            use super::super::{State, blake3::Blake3};
            let stack = super::super::STACK_READ_BUFFER_SIZE;
            let segment = 4096;
            let threshold = 3 * stack + 5000;
            // The stack phase hashes at most 64 KiB, so this much room
            // overflows only after it; `with_len` takes whole chunks, and
            // u64::MAX is 1023 past one.
            let room = 1023 + 70 * 1024;
            for len in [threshold - 1, threshold + 3 * segment + 100] {
                let input = pattern(len);
                for step in [1000, usize::MAX] {
                    let hasher = Hasher {
                        state: State::Blake3(Box::new(Blake3::with_len(u64::MAX - room))),
                    };
                    let error = hasher
                        .digest_reader_parallel_with(
                            TestReader::new(&input, step),
                            3,
                            threshold as u64,
                            segment,
                        )
                        .unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{len}, {step}");
                    assert!(
                        error
                            .get_ref()
                            .is_some_and(|inner| inner.is::<super::super::UpdateError>()),
                        "{len}, {step}"
                    );
                }
            }
        }

        /// `Prefixed` returns its chunks in order, across an empty chunk and
        /// reads that end inside a chunk, then the rest of the stream.
        #[test]
        fn prefixed_reads_the_chunks_then_the_rest() {
            let chunks = vec![vec![1, 2, 3], Vec::new(), vec![4, 5], vec![6]];
            let mut reader = super::super::Prefixed {
                chunks: &chunks,
                offset: 0,
                rest: &[7u8, 8, 9][..],
            };
            assert_eq!(reader.read(&mut []).unwrap(), 0);
            let mut buffer = [0; 2];
            assert_eq!(reader.read(&mut buffer).unwrap(), 2);
            assert_eq!(buffer, [1, 2]);
            // The rest of the first chunk, not more: a read stays in one chunk.
            assert_eq!(reader.read(&mut buffer).unwrap(), 1);
            assert_eq!(buffer[0], 3);
            // The empty chunk is skipped.
            assert_eq!(reader.read(&mut buffer).unwrap(), 2);
            assert_eq!(buffer, [4, 5]);
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, [6, 7, 8, 9]);
            assert_eq!(reader.read(&mut buffer).unwrap(), 0);
        }

        /// Pseudo-random bytes from a fixed seed (SplitMix64), so the input is
        /// not periodic like `pattern`.
        fn random(len: usize) -> Vec<u8> {
            let mut state: u64 = 42;
            (0..len)
                .map(|_| {
                    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    (z ^ (z >> 31)) as u8
                })
                .collect()
        }

        /// The algorithms whose segment checksums combine.
        const COMBINING: &[Algorithm] = &[
            #[cfg(feature = "crc32")]
            Algorithm::Crc32,
            #[cfg(feature = "crc32c")]
            Algorithm::Crc32c,
            #[cfg(feature = "crc64-nvme")]
            Algorithm::Crc64Nvme,
            #[cfg(feature = "adler32")]
            Algorithm::Adler32,
            #[cfg(feature = "crc32-cksum")]
            Algorithm::Crc32Cksum,
            #[cfg(feature = "crc64-xz")]
            Algorithm::Crc64Xz,
        ];

        /// The digest of `input` with `input[..prior]` given to `update` and
        /// the rest read through the parallel path, for `algorithm`.
        fn parallel_for(
            algorithm: Algorithm,
            input: &[u8],
            prior: usize,
            reader_step: usize,
            threads: usize,
            threshold: u64,
            segment_len: usize,
        ) -> String {
            let mut hasher = Hasher::new(algorithm);
            hasher.update(&input[..prior]).unwrap();
            let reader = TestReader::new(&input[prior..], reader_step);
            hasher
                .digest_reader_parallel_with(reader, threads, threshold, segment_len)
                .unwrap()
                .to_hex()
        }

        fn expected_for(algorithm: Algorithm, input: &[u8]) -> String {
            hash_bytes(algorithm, input).unwrap().to_hex()
        }

        /// Lengths on both sides of every segment boundary up to four
        /// segments, of the 5000-byte threshold and of the 32 KiB stack buffer.
        fn combine_lengths(segment: usize) -> Vec<usize> {
            let mut lengths = vec![0, 1, 2, 4999, 5000, 5001, 32_768, 32_769];
            for multiple in 1..=4 {
                let at = multiple * segment;
                lengths.extend([at - 1, at, at + 1]);
            }
            lengths.sort_unstable();
            lengths.dedup();
            lengths
        }

        #[test]
        fn combining_digests_match_for_every_segment_threshold_and_thread_count() {
            for &algorithm in COMBINING {
                for segment in [1, 7, 1024, 4096, 65536] {
                    for len in combine_lengths(segment) {
                        // One-byte segments over long inputs only cost time.
                        if segment < 1024 && len > 6000 {
                            continue;
                        }
                        let input = pattern(len);
                        let want = expected_for(algorithm, &input);
                        for threshold in [0, 5000, len as u64 + 1] {
                            for threads in [2, 3, 8] {
                                for step in [usize::MAX, 4097] {
                                    assert_eq!(
                                        parallel_for(
                                            algorithm, &input, 0, step, threads, threshold, segment
                                        ),
                                        want,
                                        "{}: segment {segment}, len {len}, threshold \
                                         {threshold}, threads {threads}, step {step}",
                                        algorithm.name()
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn combining_digests_match_for_awkward_reads_and_prior_updates() {
            for &algorithm in COMBINING {
                for segment in [1, 7, 1024] {
                    for len in [0, 1, 7, 8, 1023, 1025, 5001, 6000] {
                        for prior in [0, 1, 1500] {
                            let input = pattern(prior + len);
                            let want = expected_for(algorithm, &input);
                            for step in [1, 7, 1000, 4097, usize::MAX] {
                                for threshold in [0, 5000] {
                                    assert_eq!(
                                        parallel_for(
                                            algorithm, &input, prior, step, 3, threshold, segment
                                        ),
                                        want,
                                        "{}: segment {segment}, len {len}, prior {prior}, \
                                         step {step}, threshold {threshold}",
                                        algorithm.name()
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn combining_digests_match_on_a_random_200_kib_input() {
            let input = random(200 * 1024 + 17);
            for &algorithm in COMBINING {
                let want = expected_for(algorithm, &input);
                for segment in [1000, 4096, 65536] {
                    for (threads, prior) in [(2, 0), (8, 1500)] {
                        assert_eq!(
                            parallel_for(algorithm, &input, prior, 999, threads, 5000, segment),
                            want,
                            "{}: segment {segment}, threads {threads}",
                            algorithm.name()
                        );
                    }
                }
            }
        }

        #[test]
        fn combining_reads_errors_and_spawns_like_blake3() {
            let input = pattern(20 * 1024);
            for &algorithm in COMBINING {
                // Read errors before the threshold, mid-segment and in the last segment.
                for fail_at in [0, 100, 4999, 5000, 6000, 9000, 20 * 1024 - 1] {
                    let mut reader = TestReader::new(&input, 1000);
                    reader.fail_at = Some(fail_at);
                    let error = Hasher::new(algorithm)
                        .digest_reader_parallel_with(reader, 3, 5000, 4096)
                        .unwrap_err();
                    assert_eq!(error.to_string(), "test failure", "{fail_at}");
                }
                // Interrupted reads are retried.
                let mut reader = TestReader::new(&input, 999);
                reader.interrupt = true;
                let digest = Hasher::new(algorithm)
                    .digest_reader_parallel_with(reader, 4, 3000, 1024)
                    .unwrap();
                assert_eq!(digest.to_hex(), expected_for(algorithm, &input));
                // No thread below the threshold or for one segment after it,
                // and none with zero or one thread.
                for (len, threads, spawns) in [(5000, 4, 0), (6024, 4, 0), (6025, 4, 1)] {
                    let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                    let digest = Hasher::new(algorithm)
                        .digest_reader_parallel_with(
                            TestReader::new(&input[..len], 1000),
                            threads,
                            5000,
                            1024,
                        )
                        .unwrap();
                    assert_eq!(digest.to_hex(), expected_for(algorithm, &input[..len]));
                    let spawned = segment::SPAWN_ATTEMPTS.with(|count| count.get()) - before;
                    assert_eq!(spawned, spawns, "{}: {len}", algorithm.name());
                }
                for threads in [0, 1] {
                    let before = segment::SPAWN_ATTEMPTS.with(|count| count.get());
                    let digest = Hasher::new(algorithm)
                        .digest_reader_parallel_with(&input[..], threads, 0, 1024)
                        .unwrap();
                    assert_eq!(digest.to_hex(), expected_for(algorithm, &input));
                    assert_eq!(segment::SPAWN_ATTEMPTS.with(|count| count.get()), before);
                }
            }
        }

        /// Each combining algorithm's generated reference set: every prefix
        /// length of the `i % 251` pattern, with 64-byte segments, and the
        /// first 300 lengths with 7-byte segments.
        #[test]
        fn combining_reference_lengths_through_small_segments() {
            let files: &[(Algorithm, &str)] = &[
                #[cfg(feature = "crc32")]
                (
                    Algorithm::Crc32,
                    include_str!("../../../tests/vectors/crc32/reference-lengths.tsv"),
                ),
                #[cfg(feature = "crc32c")]
                (
                    Algorithm::Crc32c,
                    include_str!("../../../tests/vectors/crc32c/reference-lengths.tsv"),
                ),
                #[cfg(feature = "crc64-nvme")]
                (
                    Algorithm::Crc64Nvme,
                    include_str!("../../../tests/vectors/crc64-nvme/reference-lengths.tsv"),
                ),
                #[cfg(feature = "adler32")]
                (
                    Algorithm::Adler32,
                    include_str!("../../../tests/vectors/adler32/reference-lengths.tsv"),
                ),
                #[cfg(feature = "crc32-cksum")]
                (
                    Algorithm::Crc32Cksum,
                    include_str!("../../../tests/vectors/crc32-cksum/reference-lengths.tsv"),
                ),
                #[cfg(feature = "crc64-xz")]
                (
                    Algorithm::Crc64Xz,
                    include_str!("../../../tests/vectors/crc64-xz/reference-lengths.tsv"),
                ),
            ];
            let input = pattern(4160);
            for &(algorithm, text) in files {
                let mut cases = 0;
                for line in text.lines().filter(|line| !line.starts_with('#')) {
                    let (len, hash) = line.split_once('\t').unwrap();
                    let len: usize = len.parse().unwrap();
                    assert_eq!(len, cases, "lengths must be 0..=4160 in order");
                    let input = &input[..len];
                    let mut configs = vec![(64, 3)];
                    if len <= 300 {
                        configs.push((7, 2));
                    }
                    for (segment, threads) in configs {
                        assert_eq!(
                            parallel_for(algorithm, input, 0, usize::MAX, threads, 0, segment),
                            hash,
                            "{}: {len}, segment {segment}",
                            algorithm.name()
                        );
                    }
                    cases += 1;
                }
                assert_eq!(cases, 4161, "{}", algorithm.name());
            }
        }

        /// With `Execution::simd`, the workers compute the partials and the
        /// calling thread the rest with the CRC back end where it is usable;
        /// the digest equals the portable one for small segments, threshold
        /// 0, a prior update and several thread counts.
        #[cfg(any(
            feature = "crc32",
            feature = "crc32c",
            feature = "crc64-nvme",
            feature = "crc64-xz"
        ))]
        fn check_simd_partials(algorithm: Algorithm) {
            use super::super::{Execution, Params};
            let simd = || {
                Hasher::with_execution(algorithm, &Params::new(), &Execution::new().simd(true))
                    .unwrap()
            };
            assert_eq!(simd().is_accelerated(), algorithm.accelerated());
            let input = random(20_003);
            for len in [0, 1, 7, 8, 9, 63, 64, 65, 1000, 4999, 20_003] {
                let want = expected_for(algorithm, &input[..len]);
                for segment in [1, 7, 8, 64, 1000, 4096] {
                    if segment < 64 && len > 5000 {
                        continue;
                    }
                    for (threads, prior) in [(2, 0), (3, 5), (8, 0)] {
                        let prior = prior.min(len);
                        let mut hasher = simd();
                        hasher.update(&input[..prior]).unwrap();
                        let reader = TestReader::new(&input[prior..len], 4097);
                        let digest = hasher
                            .digest_reader_parallel_with(reader, threads, 0, segment)
                            .unwrap();
                        assert_eq!(
                            digest.to_hex(),
                            want,
                            "{}: len {len}, segment {segment}, threads {threads}, prior {prior}",
                            algorithm.name()
                        );
                    }
                }
            }
        }

        #[cfg(feature = "crc32")]
        #[test]
        fn crc32_simd_partials_match_the_portable_digest() {
            check_simd_partials(Algorithm::Crc32);
        }

        #[cfg(feature = "crc32c")]
        #[test]
        fn crc32c_simd_partials_match_the_portable_digest() {
            check_simd_partials(Algorithm::Crc32c);
        }

        #[cfg(feature = "crc64-nvme")]
        #[test]
        fn crc64_nvme_simd_partials_match_the_portable_digest() {
            check_simd_partials(Algorithm::Crc64Nvme);
        }

        #[cfg(feature = "crc64-xz")]
        #[test]
        fn crc64_xz_simd_partials_match_the_portable_digest() {
            check_simd_partials(Algorithm::Crc64Xz);
        }

        #[cfg(feature = "adler32")]
        #[test]
        fn adler32_ff_lengths_through_small_segments() {
            let text = include_str!("../../../tests/vectors/adler32/reference-ff-lengths.tsv");
            let input = vec![0xff; 6000];
            let mut cases = 0;
            for line in text.lines().filter(|line| !line.starts_with('#')) {
                let (len, hash) = line.split_once('\t').unwrap();
                let len: usize = len.parse().unwrap();
                assert_eq!(len, cases);
                let segment = if len.is_multiple_of(7) { 64 } else { 1024 };
                assert_eq!(
                    parallel_for(
                        Algorithm::Adler32,
                        &input[..len],
                        0,
                        usize::MAX,
                        3,
                        0,
                        segment
                    ),
                    hash,
                    "{len}"
                );
                cases += 1;
            }
            assert_eq!(cases, 6001);
        }
    }
}
