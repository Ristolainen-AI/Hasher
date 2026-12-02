use crate::{benchmark::BenchmarkArgs, schedule};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};
use hasher::{Algorithm, Execution, Hasher, ParamError, Parameter, Params};
use std::{
    fmt::Display,
    io::{self, Write},
    path::PathBuf,
};

/// Task-oriented examples printed after the top-level help.
const EXAMPLES: &str = "\
Examples:
  Hash a file (SHA-256 unless -a selects another algorithm):
    hasher hash file.iso
  Check a file against a published digest:
    hasher check --expect HEX file.iso
  Create a checksum list, then verify it:
    hasher hash *.iso > SHA256SUMS
    hasher check SHA256SUMS
  Hash piped data:
    printf 'hello' | hasher hash
  Look up an algorithm's names, sizes and parameters:
    hasher algorithms blake3";

/// Help heading of the options that set algorithm parameters.
const ALGORITHM_OPTIONS: &str = "Algorithm options";

/// Help heading of the options that change speed but never the digests.
pub(crate) const PERFORMANCE: &str = "Performance";

#[derive(Debug, Parser)]
#[command(
    name = "hasher",
    version,
    about,
    arg_required_else_help = true,
    after_help = EXAMPLES
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Print one digest line per input
    Hash(HashArgs),
    /// Verify files against a list of digests, or one file against a digest
    #[command(override_usage = "hasher check [OPTIONS] [SUMFILE]...\n       \
                                hasher check [OPTIONS] --expect <HEX> <FILE>")]
    Check(CheckArgs),
    /// Show supported algorithms, or the details of one
    #[command(visible_alias = "list")]
    Algorithms(AlgorithmsArgs),
    /// Measure in-memory hashing throughput on this machine
    Benchmark(BenchmarkArgs),
}

#[derive(Debug, Args)]
pub(crate) struct HashArgs {
    /// Digest algorithm; `hasher algorithms` lists the names
    #[arg(
        short,
        long,
        value_name = "NAME",
        default_value = "sha256",
        hide_possible_values = true
    )]
    pub(crate) algorithm: AlgorithmName,

    /// Compare the digest of the single input with HEX and print OK or MISMATCH
    ///
    /// HEX must have as many hex digits as the algorithm's digest, in either
    /// case, or be the digest in padded standard base64 (as --base64 prints
    /// it). A value made only of hex digits is read as hex, anything else as
    /// padded base64. Prints `<label>: OK` and exits 0 on a match, or
    /// `<label>: MISMATCH` and exits 1. `hasher check --expect` does the same
    /// with `check`'s verdicts.
    #[arg(long, value_name = "HEX")]
    pub(crate) expect: Option<String>,

    /// Print digests in base64 instead of hex
    ///
    /// Writes each digest in standard base64 with `=` padding (RFC 4648), as
    /// OneDrive and Microsoft Graph show QuickXorHash, instead of lowercase
    /// hex. The label and the line format are unchanged. With --expect, reads
    /// that value as padded base64 only, never as hex.
    #[arg(long)]
    pub(crate) base64: bool,

    #[command(flatten)]
    pub(crate) parameters: ParameterArgs,

    #[command(flatten)]
    pub(crate) performance: PerformanceArgs,

    /// Files to hash in order; - reads stdin. Without FILE, reads stdin unless it is a terminal
    #[arg(value_name = "FILE")]
    pub(crate) files: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct CheckArgs {
    /// Digest algorithm the list was made with; `hasher algorithms` lists the names
    #[arg(
        short,
        long,
        value_name = "NAME",
        default_value = "sha256",
        hide_possible_values = true
    )]
    pub(crate) algorithm: AlgorithmName,

    /// Verify the one FILE against HEX instead of reading a list
    ///
    /// HEX must have as many hex digits as the algorithm's digest, in either
    /// case, or be the digest in padded standard base64. A value made only of
    /// hex digits is read as hex, anything else as padded base64. Takes
    /// exactly one operand, the file to hash (- reads stdin), and prints the
    /// same `<label>: OK` or `<label>: FAILED` verdict as a list
    /// line.
    #[arg(long, value_name = "HEX")]
    pub(crate) expect: Option<String>,

    /// Read every digest as base64, never as hex
    ///
    /// Every digest of the list, or the --expect value, must be the digest in
    /// padded standard base64, as `hasher hash --base64` writes it; a hex
    /// digest is then a malformed line, or a usage error for --expect.
    /// Without it, a digest made only of hex digits is read as hex and
    /// anything else as base64, so a base64 digest that happens to contain
    /// only hex-digit characters is reported as the wrong length; use
    /// --base64 for such lists.
    #[arg(long)]
    pub(crate) base64: bool,

    /// Print only failures
    #[arg(short, long)]
    pub(crate) quiet: bool,

    #[command(flatten)]
    pub(crate) parameters: ParameterArgs,

    #[command(flatten)]
    pub(crate) performance: PerformanceArgs,

    /// Checksum lists; - reads stdin [default: stdin unless it is a terminal]
    ///
    /// Files of `<digest>  <label>` lines, as written by `hasher hash`, with
    /// the digest in hex or, as `hasher hash --base64` writes it, in padded
    /// standard base64; one list may mix both. - reads stdin. Without
    /// SUMFILE, reads the list from stdin unless stdin is a terminal. With --expect, the one operand is the FILE to verify instead
    /// (- reads stdin), and there is no implicit stdin.
    #[arg(value_name = "SUMFILE")]
    pub(crate) operands: Vec<PathBuf>,
}

/// The options of `hash` and `check` that set algorithm parameters.
#[derive(Debug, Args)]
pub(crate) struct ParameterArgs {
    /// Seed for the seeded algorithms [default: 0; cityhash64: none]
    ///
    /// For xxh32, xxh64, xxh3-64, xxh3-128 (not together with --key),
    /// murmur3-x86-32, murmur3-x64-128, murmur2, cityhash64, wyhash and
    /// rapidhash-v3. An unsigned integer in
    /// decimal, or hexadecimal after 0x; at most 4294967295 (0xffffffff) for
    /// xxh32 and the MurmurHash algorithms, a u64 for the others. The
    /// default is 0, except for cityhash64, which has no default: without
    /// --seed it computes the unseeded function, with one (0 included) the
    /// seeded function, so seed 0 gives another digest; with --seed0 as well,
    /// --seed is the second seed of the two-seed function.
    #[arg(long, value_name = "N", value_parser = parse_seed, help_heading = ALGORITHM_OPTIONS)]
    pub(crate) seed: Option<u64>,

    /// First seed of the two-seed cityhash64; needs --seed [default: none]
    ///
    /// For cityhash64 only, and only together with --seed: with both it
    /// computes CityHash64WithSeeds(seed0, seed1), where seed1 is --seed. An
    /// unsigned 64-bit integer in decimal, or hexadecimal after 0x. --seed0
    /// 0x9ae16a3b2f90404f (k2) gives the same digest as --seed alone.
    #[arg(long, value_name = "N", value_parser = parse_seed, help_heading = ALGORITHM_OPTIONS)]
    pub(crate) seed0: Option<u64>,

    /// Key in hex for SipHash, or custom secret for XXH3 (see --help)
    ///
    /// Hex digits, two per byte in order, optionally after 0x. For
    /// siphash-2-4 and siphash-1-3: exactly 16 bytes (32 hex digits); the
    /// default all-zero key makes the digest a checksum, not a MAC. For
    /// xxh3-64 and xxh3-128: a custom secret of 136 to 4096 bytes (272 to
    /// 8192 hex digits) used in place of the default secret, as
    /// XXH3_64bits_withSecret and XXH3_128bits_withSecret; there is no
    /// default key, and it cannot be combined with --seed. Other users of
    /// this machine can see a key given here in the process list.
    #[arg(long, value_name = "HEX", value_parser = parse_key, help_heading = ALGORITHM_OPTIONS)]
    pub(crate) key: Option<Key>,

    /// Output length in bytes for shake256, shake128 and kt128 [default: 64, 32, 32]
    ///
    /// An unsigned decimal integer from 1 to 65536. The default is 64 bytes
    /// for shake256 and 32 bytes for shake128 and kt128.
    #[arg(
        long,
        value_name = "BYTES",
        value_parser = parse_output_length,
        help_heading = ALGORITHM_OPTIONS
    )]
    pub(crate) output_length: Option<u64>,
}

/// The options of `hash` and `check` that change speed but never the output.
#[derive(Debug, Args)]
pub(crate) struct PerformanceArgs {
    /// Most files hashed at once, 1 to 32 [default: logical CPUs, at most 32]
    ///
    /// An unsigned decimal integer from 1 to 32. It is also the number of
    /// threads one input alone may use if its algorithm can split it (see
    /// `supports_parallel` in `hasher algorithms NAME`). The default is the
    /// number of logical CPUs, at most 32. The output does not depend on it.
    #[arg(short, long, value_name = "N", value_parser = schedule::parse_jobs, help_heading = PERFORMANCE)]
    pub(crate) jobs: Option<u8>,

    /// Use accelerated back ends where this CPU has them; digests are unchanged
    ///
    /// Uses the algorithm's accelerated back end where this CPU supports it
    /// (the SIMD column of `hasher algorithms`). The digests and verdicts are
    /// the same with and without it.
    // Hidden from help in a build without the `simd` feature, where it is
    // still parsed so that `execution` can reject it as a usage error.
    #[arg(long, hide = !cfg!(feature = "simd"), help_heading = PERFORMANCE)]
    pub(crate) simd: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AlgorithmsArgs {
    /// Show the details of this algorithm (a canonical name or an alias)
    #[arg(value_name = "NAME", hide_possible_values = true)]
    pub(crate) name: Option<AlgorithmName>,
}

/// The algorithms accepted by `--algorithm` and printed by `hasher list`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum AlgorithmName {
    #[value(name = "sha256", alias = "sha-256")]
    Sha256,
    #[value(name = "sha512", alias = "sha-512")]
    Sha512,
    #[value(name = "md5")]
    Md5,
    #[value(name = "sha1", alias = "sha-1")]
    Sha1,
    #[value(name = "crc32", alias = "crc-32")]
    Crc32,
    #[value(name = "crc32c", alias = "crc-32c")]
    Crc32c,
    #[value(name = "sha384", alias = "sha-384")]
    Sha384,
    #[value(name = "xxh64", alias = "xxhash64")]
    Xxh64,
    #[value(name = "blake2b-512", alias = "blake2b512")]
    Blake2b512,
    #[value(name = "sha3-256", alias = "sha3_256")]
    Sha3_256,
    #[value(name = "blake3", alias = "b3")]
    Blake3,
    #[value(name = "xxh3-64", aliases = ["xxh3", "xxh3_64"])]
    Xxh3_64,
    #[value(name = "xxh3-128", aliases = ["xxh128", "xxh3_128"])]
    Xxh3_128,
    #[value(name = "crc64-nvme", alias = "crc64nvme")]
    Crc64Nvme,
    #[value(name = "adler32", alias = "adler-32")]
    Adler32,
    #[value(name = "sha224", alias = "sha-224")]
    Sha224,
    #[value(name = "sha3-512", alias = "sha3_512")]
    Sha3_512,
    #[value(name = "keccak-256", alias = "keccak256")]
    Keccak256,
    #[value(name = "siphash-2-4", alias = "siphash24")]
    SipHash24,
    #[value(name = "shake256", alias = "shake-256")]
    Shake256,
    #[value(name = "crc32-cksum", aliases = ["cksum", "crc32-posix"])]
    Crc32Cksum,
    #[value(name = "shake128", alias = "shake-128")]
    Shake128,
    #[value(name = "sha512-256", aliases = ["sha512/256", "sha-512/256", "sha512_256"])]
    Sha512_256,
    #[value(name = "xxh32", alias = "xxhash32")]
    Xxh32,
    #[value(name = "fnv1a-64", aliases = ["fnv1a64", "fnv-1a-64"])]
    Fnv1a64,
    #[value(name = "fnv1a-32", aliases = ["fnv1a32", "fnv-1a-32"])]
    Fnv1a32,
    #[value(
        name = "murmur3-x86-32",
        aliases = ["murmurhash3-x86-32", "mmh3-32", "murmur3-32"]
    )]
    Murmur3X86_32,
    #[value(name = "murmur3-x64-128", aliases = ["murmurhash3-x64-128", "mmh3-128"])]
    Murmur3X64_128,
    #[value(name = "sm3")]
    Sm3,
    #[value(name = "ripemd160", aliases = ["ripemd-160", "rmd160"])]
    Ripemd160,
    #[value(name = "blake2s-256", alias = "blake2s256")]
    Blake2s256,
    #[value(name = "sha3-384", alias = "sha3_384")]
    Sha3_384,
    #[value(name = "sha3-224", alias = "sha3_224")]
    Sha3_224,
    #[value(name = "md4")]
    Md4,
    #[value(name = "crc64-xz", alias = "crc64xz")]
    Crc64Xz,
    #[value(name = "whirlpool")]
    Whirlpool,
    #[value(name = "sum-bsd", aliases = ["bsd", "sumbsd"])]
    SumBsd,
    #[value(name = "sum-sysv", aliases = ["sysv", "sumsysv"])]
    SumSysv,
    #[value(name = "crc16-xmodem", alias = "crc16xmodem")]
    Crc16Xmodem,
    #[value(name = "crc16-modbus", alias = "crc16modbus")]
    Crc16Modbus,
    #[value(name = "sha512-224", aliases = ["sha512/224", "sha-512/224", "sha512_224"])]
    Sha512_224,
    #[value(name = "blake2sp-256", alias = "blake2sp256")]
    Blake2sp256,
    #[value(name = "murmur2", alias = "murmurhash2")]
    Murmur2,
    #[value(name = "cityhash64", alias = "city64")]
    CityHash64,
    #[value(name = "farmhash-fingerprint64", alias = "farmhashfingerprint64")]
    FarmHashFingerprint64,
    #[value(name = "wyhash")]
    Wyhash,
    #[value(name = "rapidhash-v3", alias = "rapidhashv3")]
    RapidhashV3,
    #[value(name = "quickxorhash", alias = "quickxor")]
    QuickXorHash,
    #[value(name = "kt128", aliases = ["kangarootwelve", "k12"])]
    Kt128,
    #[value(name = "streebog-256", aliases = ["streebog256", "gost12-256"])]
    Streebog256,
    #[value(name = "siphash-1-3", alias = "siphash13")]
    SipHash13,
}

impl AlgorithmName {
    pub(crate) fn algorithm(self) -> Algorithm {
        match self {
            Self::Sha256 => Algorithm::Sha256,
            Self::Sha512 => Algorithm::Sha512,
            Self::Md5 => Algorithm::Md5,
            Self::Sha1 => Algorithm::Sha1,
            Self::Crc32 => Algorithm::Crc32,
            Self::Crc32c => Algorithm::Crc32c,
            Self::Sha384 => Algorithm::Sha384,
            Self::Xxh64 => Algorithm::Xxh64,
            Self::Blake2b512 => Algorithm::Blake2b512,
            Self::Sha3_256 => Algorithm::Sha3_256,
            Self::Blake3 => Algorithm::Blake3,
            Self::Xxh3_64 => Algorithm::Xxh3_64,
            Self::Xxh3_128 => Algorithm::Xxh3_128,
            Self::Crc64Nvme => Algorithm::Crc64Nvme,
            Self::Adler32 => Algorithm::Adler32,
            Self::Sha224 => Algorithm::Sha224,
            Self::Sha3_512 => Algorithm::Sha3_512,
            Self::Keccak256 => Algorithm::Keccak256,
            Self::SipHash24 => Algorithm::SipHash24,
            Self::Shake256 => Algorithm::Shake256,
            Self::Crc32Cksum => Algorithm::Crc32Cksum,
            Self::Shake128 => Algorithm::Shake128,
            Self::Sha512_256 => Algorithm::Sha512_256,
            Self::Xxh32 => Algorithm::Xxh32,
            Self::Fnv1a64 => Algorithm::Fnv1a64,
            Self::Fnv1a32 => Algorithm::Fnv1a32,
            Self::Murmur3X86_32 => Algorithm::Murmur3X86_32,
            Self::Murmur3X64_128 => Algorithm::Murmur3X64_128,
            Self::Sm3 => Algorithm::Sm3,
            Self::Ripemd160 => Algorithm::Ripemd160,
            Self::Blake2s256 => Algorithm::Blake2s256,
            Self::Sha3_384 => Algorithm::Sha3_384,
            Self::Sha3_224 => Algorithm::Sha3_224,
            Self::Md4 => Algorithm::Md4,
            Self::Crc64Xz => Algorithm::Crc64Xz,
            Self::Whirlpool => Algorithm::Whirlpool,
            Self::SumBsd => Algorithm::SumBsd,
            Self::SumSysv => Algorithm::SumSysv,
            Self::Crc16Xmodem => Algorithm::Crc16Xmodem,
            Self::Crc16Modbus => Algorithm::Crc16Modbus,
            Self::Sha512_224 => Algorithm::Sha512_224,
            Self::Blake2sp256 => Algorithm::Blake2sp256,
            Self::Murmur2 => Algorithm::Murmur2,
            Self::CityHash64 => Algorithm::CityHash64,
            Self::FarmHashFingerprint64 => Algorithm::FarmHashFingerprint64,
            Self::Wyhash => Algorithm::Wyhash,
            Self::RapidhashV3 => Algorithm::RapidhashV3,
            Self::QuickXorHash => Algorithm::QuickXorHash,
            Self::Kt128 => Algorithm::Kt128,
            Self::Streebog256 => Algorithm::Streebog256,
            Self::SipHash13 => Algorithm::SipHash13,
        }
    }

    /// The digest length in bits; for shake256, shake128 and kt128, the
    /// default output length.
    pub(crate) fn bits(self) -> usize {
        match self {
            Self::SumBsd | Self::SumSysv | Self::Crc16Xmodem | Self::Crc16Modbus => 16,
            Self::Sha256 => 256,
            Self::Sha512 => 512,
            Self::Md5 | Self::Md4 => 128,
            Self::Sha1 | Self::Ripemd160 | Self::QuickXorHash => 160,
            Self::Crc32
            | Self::Crc32c
            | Self::Adler32
            | Self::Crc32Cksum
            | Self::Xxh32
            | Self::Fnv1a32
            | Self::Murmur3X86_32
            | Self::Murmur2 => 32,
            Self::Sha384 => 384,
            Self::Xxh64
            | Self::Xxh3_64
            | Self::Crc64Nvme
            | Self::SipHash24
            | Self::SipHash13
            | Self::Fnv1a64
            | Self::Crc64Xz
            | Self::CityHash64
            | Self::FarmHashFingerprint64
            | Self::Wyhash
            | Self::RapidhashV3 => 64,
            Self::Xxh3_128 | Self::Murmur3X64_128 => 128,
            Self::Blake2b512 | Self::Whirlpool => 512,
            Self::Sha3_256 => 256,
            Self::Blake3 => 256,
            Self::Sha224 | Self::Sha512_224 => 224,
            Self::Sha3_512 => 512,
            Self::Sha3_224 => 224,
            Self::Sha3_384 => 384,
            Self::Keccak256 => 256,
            Self::Shake256 => 512,
            Self::Shake128 | Self::Kt128 => 256,
            Self::Sha512_256 => 256,
            Self::Sm3 | Self::Streebog256 => 256,
            Self::Blake2s256 | Self::Blake2sp256 => 256,
        }
    }

    /// The number of hex digits in a digest of the default length; see
    /// [`digest_hex_digits`] for the length that `--output-length` selects.
    pub(crate) fn hex_digits(self) -> usize {
        self.bits() / 4
    }

    pub(crate) fn class(self) -> &'static str {
        match self {
            Self::Sha256
            | Self::Sha512
            | Self::Sha384
            | Self::Blake2b512
            | Self::Sha3_256
            | Self::Blake3
            | Self::Sha224
            | Self::Sha3_512
            | Self::Keccak256
            | Self::Shake256
            | Self::Shake128
            | Self::Sha512_256
            | Self::Sm3
            | Self::Blake2s256
            | Self::Sha3_384
            | Self::Sha3_224
            | Self::Whirlpool
            | Self::Sha512_224
            | Self::Blake2sp256
            | Self::Kt128
            | Self::Streebog256 => "cryptographic",
            Self::Md5 | Self::Sha1 | Self::Ripemd160 | Self::Md4 => "legacy",
            Self::Crc32
            | Self::Crc32c
            | Self::Xxh64
            | Self::Xxh3_64
            | Self::Xxh3_128
            | Self::Crc64Nvme
            | Self::Adler32
            | Self::Crc32Cksum
            | Self::Xxh32
            | Self::Crc64Xz
            | Self::SumBsd
            | Self::SumSysv
            | Self::Crc16Xmodem
            | Self::Crc16Modbus
            | Self::QuickXorHash => "checksum",
            Self::SipHash24 | Self::SipHash13 => "keyed",
            Self::Fnv1a64
            | Self::Fnv1a32
            | Self::Murmur3X86_32
            | Self::Murmur3X64_128
            | Self::Murmur2
            | Self::CityHash64
            | Self::FarmHashFingerprint64
            | Self::Wyhash
            | Self::RapidhashV3 => "non-cryptographic",
        }
    }

    /// The canonical name followed by the aliases, from the clap value definition.
    pub(crate) fn names(self) -> Vec<String> {
        self.to_possible_value()
            .expect("no algorithm is skipped")
            .get_name_and_aliases()
            .map(str::to_owned)
            .collect()
    }

    /// The ranges and defaults of the parameters this algorithm accepts, in
    /// the order of `Algorithm::parameters()`. The library checks these values
    /// but does not expose them, so this is the CLI's one copy of them; a unit
    /// test checks every entry against `Hasher::with_params`.
    pub(crate) fn parameter_specs(self) -> &'static [ParameterSpec] {
        match self {
            Self::Xxh32 | Self::Murmur3X86_32 | Self::Murmur3X64_128 | Self::Murmur2 => {
                &[ParameterSpec::Seed {
                    max: u32::MAX as u64,
                    zero_is_unset: true,
                }]
            }
            Self::Xxh64 | Self::Wyhash | Self::RapidhashV3 => &[ParameterSpec::Seed {
                max: u64::MAX,
                zero_is_unset: true,
            }],
            // The key is a custom secret, which excludes the seed.
            Self::Xxh3_64 | Self::Xxh3_128 => &[
                ParameterSpec::Seed {
                    max: u64::MAX,
                    zero_is_unset: true,
                },
                ParameterSpec::Key {
                    min: 136,
                    max: 4096,
                    zero_is_unset: false,
                },
            ],
            // Without a seed CityHash64, with one (0 included)
            // CityHash64WithSeed, with seed0 as well CityHash64WithSeeds.
            Self::CityHash64 => &[
                ParameterSpec::Seed {
                    max: u64::MAX,
                    zero_is_unset: false,
                },
                ParameterSpec::Seed0 {
                    max: u64::MAX,
                    unset_value: 0x9ae1_6a3b_2f90_404f,
                },
            ],
            Self::SipHash24 | Self::SipHash13 => &[ParameterSpec::Key {
                min: 16,
                max: 16,
                zero_is_unset: true,
            }],
            Self::Shake256 => &[ParameterSpec::OutputLength {
                min: 1,
                max: 65_536,
                default: 64,
            }],
            Self::Shake128 | Self::Kt128 => &[ParameterSpec::OutputLength {
                min: 1,
                max: 65_536,
                default: 32,
            }],
            Self::Sha256
            | Self::Sha512
            | Self::Md5
            | Self::Sha1
            | Self::Crc32
            | Self::Crc32c
            | Self::Sha384
            | Self::Blake2b512
            | Self::Sha3_256
            | Self::Blake3
            | Self::Crc64Nvme
            | Self::Adler32
            | Self::Sha224
            | Self::Sha3_512
            | Self::Keccak256
            | Self::Crc32Cksum
            | Self::Sha512_256
            | Self::Fnv1a64
            | Self::Fnv1a32
            | Self::Sm3
            | Self::Ripemd160
            | Self::Blake2s256
            | Self::Sha3_384
            | Self::Sha3_224
            | Self::Md4
            | Self::Crc64Xz
            | Self::Whirlpool
            | Self::SumBsd
            | Self::SumSysv
            | Self::Crc16Xmodem
            | Self::Crc16Modbus
            | Self::Sha512_224
            | Self::Blake2sp256
            | Self::FarmHashFingerprint64
            | Self::QuickXorHash
            | Self::Streebog256 => &[],
        }
    }
}

/// The accepted values and the default of one parameter of one algorithm, as
/// `hasher algorithms NAME` describes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParameterSpec {
    /// `--seed`: 0 to `max`. With `zero_is_unset`, no seed is seed 0;
    /// without it (CityHash64), no seed selects the unseeded function and
    /// seed 0 gives another digest.
    Seed { max: u64, zero_is_unset: bool },
    /// `--seed0`: 0 to `max`, accepted only together with `--seed`; with the
    /// seed, `unset_value` (CityHash64's `k2`) gives the same digest as no
    /// `--seed0`.
    Seed0 { max: u64, unset_value: u64 },
    /// `--key`: `min` to `max` bytes. With `zero_is_unset` (SipHash) the
    /// default is the all-zero key; without it (XXH3, whose key is a custom
    /// secret) there is no default key, and an algorithm that also has a
    /// `Seed` entry rejects the two together.
    Key {
        min: usize,
        max: usize,
        zero_is_unset: bool,
    },
    /// `--output-length`: `min` to `max` bytes, `default` when unset.
    OutputLength {
        min: usize,
        max: usize,
        default: usize,
    },
}

impl ParameterSpec {
    /// The library parameter this entry describes.
    pub(crate) fn parameter(self) -> Parameter {
        match self {
            Self::Seed { .. } => Parameter::Seed,
            Self::Seed0 { .. } => Parameter::Seed0,
            Self::Key { .. } => Parameter::Key,
            Self::OutputLength { .. } => Parameter::OutputLength,
        }
    }
}

/// Parses a `--seed` or `--seed0` value: decimal digits, or `0x` followed by hex digits in
/// either case, with no sign, space or separator, and at most `u64::MAX`.
pub(crate) fn parse_seed(text: &str) -> Result<u64, String> {
    let (digits, radix) = match text.strip_prefix("0x") {
        Some(hex) => (hex, 16),
        None => (text, 10),
    };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return Err("expected a decimal integer or 0x followed by hex digits".to_owned());
    }
    u64::from_str_radix(digits, radix).map_err(|_| format!("the seed must be at most {}", u64::MAX))
}

/// Parses a `--output-length` value: decimal digits with no sign, space or
/// separator, at most `u64::MAX`. The value is a `u64` rather than a `usize`,
/// so that the accepted text and the messages do not depend on the target's
/// word size. The range the algorithm accepts is checked by [`params`], so
/// that the error can name the algorithm.
pub(crate) fn parse_output_length(text: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err("expected an unsigned decimal integer".to_owned());
    }
    text.parse()
        .map_err(|_| format!("the length must be at most {}", u64::MAX))
}

/// A `--key` value: the key bytes in the order written. Its `Debug` output
/// does not show them, so a parsed command line can be printed safely.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Key(Vec<u8>);

impl std::fmt::Debug for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Key(<{} bytes redacted>)", self.0.len())
    }
}

/// Parses a `--key` value: an even number of hex digits in either case,
/// optionally after `0x`, with no sign, space or separator, read as bytes in
/// the order written. The length the algorithm needs is checked by [`params`],
/// so that the error can name the algorithm.
pub(crate) fn parse_key(text: &str) -> Result<Key, String> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return Err("expected hex digits, optionally after 0x".to_owned());
    }
    if !digits.len().is_multiple_of(2) {
        return Err(format!(
            "expected an even number of hex digits, two per key byte, not {}",
            digits.len()
        ));
    }
    let bytes = digits
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII hex digits");
            u8::from_str_radix(pair, 16).expect("two hex digits")
        })
        .collect();
    Ok(Key(bytes))
}

/// The parameters given on the command line of `command`, checked against
/// `algorithm` so that an unsupported one, a key of the wrong length, an
/// output length out of range, a seed above the algorithm's largest, or a
/// `--seed0` without `--seed`, is a usage error before any input is read.
pub(crate) fn params(
    command: &str,
    algorithm: AlgorithmName,
    seed: Option<u64>,
    seed0: Option<u64>,
    key: Option<&Key>,
    output_length: Option<u64>,
) -> Result<Params, clap::Error> {
    let mut params = Params::new();
    if let Some(seed) = seed {
        params = params.seed(seed);
    }
    if let Some(seed0) = seed0 {
        params = params.seed0(seed0);
    }
    if let Some(key) = key {
        params = params.key(&key.0);
    }
    if let Some(output_length) = output_length {
        // A length above `usize::MAX` (possible only on a 32-bit target) is
        // passed as `usize::MAX`, which is above every algorithm's maximum, so
        // the library rejects it as it rejects any other length out of range;
        // the message below then names the length as given. A length the
        // library accepts is therefore never clamped.
        params = params.output_length(usize::try_from(output_length).unwrap_or(usize::MAX));
    }
    match Hasher::with_params(algorithm.algorithm(), &params) {
        Ok(_) => Ok(params),
        Err(error @ ParamError::InvalidKeyLength { min, max, .. }) if min == max => {
            Err(usage_error(
                command,
                ErrorKind::InvalidValue,
                format!("--key: {error} ({} hex digits)", 2 * min),
            ))
        }
        Err(error @ ParamError::InvalidKeyLength { min, max, .. }) => Err(usage_error(
            command,
            ErrorKind::InvalidValue,
            format!("--key: {error} ({} to {} hex digits)", 2 * min, 2 * max),
        )),
        Err(error @ ParamError::InvalidOutputLength { actual, .. }) => {
            // The library's message ends with the length it was given, which
            // differs from the length on the command line only when that was
            // clamped above; name the length as given, on every word size.
            let message = error.to_string();
            let given = output_length.expect("an output length was set");
            let message = message
                .strip_suffix(&format!(", not {actual}"))
                .map_or(message.clone(), |range| format!("{range}, not {given}"));
            Err(usage_error(
                command,
                ErrorKind::InvalidValue,
                format!("--output-length: {message}"),
            ))
        }
        Err(error @ ParamError::InvalidSeed { .. }) => Err(usage_error(
            command,
            ErrorKind::InvalidValue,
            format!("--seed: {error}"),
        )),
        Err(error) => Err(usage_error(
            command,
            ErrorKind::ArgumentConflict,
            format!("--{}: {error}", error.parameter().name()),
        )),
    }
}

impl ParameterArgs {
    /// The parameters on the command line of `command`, checked by [`params`].
    pub(crate) fn params(
        &self,
        command: &str,
        algorithm: AlgorithmName,
    ) -> Result<Params, clap::Error> {
        params(
            command,
            algorithm,
            self.seed,
            self.seed0,
            self.key.as_ref(),
            self.output_length,
        )
    }
}

/// The number of hex digits in a digest of `algorithm` with `params`: twice
/// the output length when one is set, otherwise the default of
/// [`AlgorithmName::hex_digits`]. `params` must have passed [`params`].
pub(crate) fn digest_hex_digits(algorithm: AlgorithmName, params: &Params) -> usize {
    params
        .get_output_length()
        .map_or(algorithm.hex_digits(), |bytes| 2 * bytes)
}

/// The execution options given on the command line of `command`. `--simd`
/// asks for the accelerated back ends, which the library uses only where it
/// has one for the algorithm and the CPU supports it. In a build without the
/// `simd` feature, `--simd` is a usage error, reported before any input is read.
pub(crate) fn execution(command: &str, simd: bool) -> Result<Execution, clap::Error> {
    if simd && !cfg!(feature = "simd") {
        return Err(usage_error(
            command,
            ErrorKind::ArgumentConflict,
            "--simd: this hasher was built without the simd feature",
        ));
    }
    Ok(Execution::new().simd(simd))
}

/// The `--jobs` limit: the given value, or the default from [`schedule::default_jobs`].
pub(crate) fn jobs(jobs: Option<u8>) -> usize {
    jobs.map_or_else(schedule::default_jobs, usize::from)
}

/// Hashes `reader` with parameters already checked by [`params`] and the
/// options from [`execution`], on up to `threads` library threads where the
/// algorithm supports it (see [`schedule::inner_threads`]). A budget of 1 is
/// exactly `digest_reader`. The digest depends on neither `threads` nor
/// `execution`.
pub(crate) fn digest_reader(
    algorithm: Algorithm,
    params: &Params,
    execution: &Execution,
    reader: impl io::Read,
    threads: usize,
) -> io::Result<hasher::Digest> {
    Hasher::with_execution(algorithm, params, execution)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
        .digest_reader_parallel(reader, threads)
}

/// Returns the built `name` subcommand, so its usage line reads `hasher <name> ...`.
pub(crate) fn subcommand(name: &str) -> clap::Command {
    let mut command = Cli::command();
    command.build();
    command
        .find_subcommand(name)
        .expect("subcommand is defined")
        .clone()
}

/// Builds a usage error that renders and exits like clap's own errors.
pub(crate) fn usage_error(name: &str, kind: ErrorKind, message: impl Display) -> clap::Error {
    subcommand(name).error(kind, message)
}

/// Writes a clap error to the stream clap selects and returns its exit status.
pub(crate) fn report(
    error: &clap::Error,
    output: &mut impl Write,
    errors: &mut impl Write,
) -> io::Result<u8> {
    let text = error.render().to_string();
    let stream: &mut dyn Write = if error.use_stderr() { errors } else { output };
    stream.write_all(text.as_bytes())?;
    stream.flush()?;
    Ok(u8::try_from(error.exit_code()).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_follows_simd_and_the_build() {
        assert_eq!(execution("hash", false).unwrap(), Execution::new());
        let simd = execution("hash", true);
        if cfg!(feature = "simd") {
            assert_eq!(simd.unwrap(), Execution::new().simd(true));
        } else {
            let error = simd.unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(error.to_string().contains("built without the simd feature"));
        }
    }

    /// Every range and default in [`AlgorithmName::parameter_specs`] holds in
    /// the library: the boundaries are accepted, the next values are rejected,
    /// and the stated default gives the same digest as the unset parameter.
    #[test]
    fn parameter_specs_match_the_library() {
        let accepts = |name: AlgorithmName, params: &Params| {
            Hasher::with_params(name.algorithm(), params).is_ok()
        };
        let digest = |name: AlgorithmName, params: &Params| {
            let mut hasher = Hasher::with_params(name.algorithm(), params).unwrap();
            hasher.update(b"abc").unwrap();
            hasher.finalize()
        };
        for &name in AlgorithmName::value_variants() {
            let specs = name.parameter_specs();
            let listed = specs
                .iter()
                .map(|spec| spec.parameter())
                .collect::<Vec<_>>();
            assert_eq!(listed, name.algorithm().parameters(), "{name:?}");
            let unset = digest(name, &Params::new());
            for &spec in specs {
                match spec {
                    ParameterSpec::Seed { max, zero_is_unset } => {
                        assert!(accepts(name, &Params::new().seed(max)), "{name:?}");
                        if let Some(above) = max.checked_add(1) {
                            assert!(!accepts(name, &Params::new().seed(above)), "{name:?}");
                        }
                        assert_eq!(
                            digest(name, &Params::new().seed(0)) == unset,
                            zero_is_unset,
                            "{name:?}"
                        );
                    }
                    ParameterSpec::Key {
                        min,
                        max,
                        zero_is_unset,
                    } => {
                        for bytes in [min, max] {
                            let key = vec![0; bytes];
                            assert!(accepts(name, &Params::new().key(&key)), "{name:?}");
                        }
                        for wrong in [min - 1, max + 1] {
                            let key = vec![0; wrong];
                            assert!(!accepts(name, &Params::new().key(&key)), "{name:?}");
                        }
                        let zero = Params::new().key(&vec![0; min]);
                        assert_eq!(digest(name, &zero) == unset, zero_is_unset, "{name:?}");
                        // A seed and a key together are rejected exactly
                        // where both are listed, seed 0 included.
                        let has_seed = specs
                            .iter()
                            .any(|spec| matches!(spec, ParameterSpec::Seed { .. }));
                        if has_seed {
                            assert!(!accepts(name, &zero.clone().seed(0)), "{name:?}");
                            assert!(!accepts(name, &zero.clone().seed(1)), "{name:?}");
                        }
                    }
                    ParameterSpec::OutputLength { min, max, default } => {
                        for length in [min, max, default] {
                            let params = Params::new().output_length(length);
                            assert!(accepts(name, &params), "{name:?} {length}");
                        }
                        for length in [min - 1, max + 1] {
                            let params = Params::new().output_length(length);
                            assert!(!accepts(name, &params), "{name:?} {length}");
                        }
                        let params = Params::new().output_length(default);
                        assert_eq!(digest(name, &params), unset, "{name:?}");
                        assert_eq!(8 * default, name.bits(), "{name:?}");
                    }
                    ParameterSpec::Seed0 { max, unset_value } => {
                        // Only together with the seed, which `Seed` above
                        // checks; any seed will do here.
                        let seeded = Params::new().seed(1);
                        assert!(accepts(name, &seeded.clone().seed0(0)), "{name:?}");
                        assert!(accepts(name, &seeded.clone().seed0(max)), "{name:?}");
                        if let Some(above) = max.checked_add(1) {
                            assert!(!accepts(name, &seeded.clone().seed0(above)), "{name:?}");
                        }
                        assert!(!accepts(name, &Params::new().seed0(0)), "{name:?}");
                        assert_eq!(
                            digest(name, &seeded.clone().seed0(unset_value)),
                            digest(name, &seeded),
                            "{name:?}"
                        );
                        assert_ne!(
                            digest(name, &seeded.clone().seed0(unset_value ^ 1)),
                            digest(name, &seeded),
                            "{name:?}"
                        );
                    }
                }
            }
        }
    }

    /// The hand-written help of `--seed`, `--seed0`, `--key` and `--output-length` names,
    /// as a whole word, exactly the algorithms whose
    /// [`AlgorithmName::parameter_specs`] list that parameter, in both
    /// commands that flatten [`ParameterArgs`].
    #[test]
    fn parameter_help_names_every_algorithm_that_takes_it() {
        let command = Cli::command();
        for subcommand in ["hash", "check"] {
            let subcommand = command
                .find_subcommand(subcommand)
                .expect("the subcommand exists");
            for (option, parameter) in [
                ("seed", Parameter::Seed),
                ("key", Parameter::Key),
                ("output-length", Parameter::OutputLength),
                ("seed0", Parameter::Seed0),
            ] {
                let arg = subcommand
                    .get_arguments()
                    .find(|arg| arg.get_long() == Some(option))
                    .expect("the option exists");
                let help = arg
                    .get_long_help()
                    .or_else(|| arg.get_help())
                    .expect("the option has help")
                    .to_string();
                let words = help
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                    .map(|word| word.trim_end_matches(['.', ',']))
                    .collect::<Vec<_>>();
                for &name in AlgorithmName::value_variants() {
                    let canonical = &name.names()[0];
                    let takes = name
                        .parameter_specs()
                        .iter()
                        .any(|spec| spec.parameter() == parameter);
                    assert_eq!(
                        words.contains(&canonical.as_str()),
                        takes,
                        "--{option} help on `{}` {} {canonical}",
                        subcommand.get_name(),
                        if takes { "omits" } else { "names" },
                    );
                }
            }
        }
    }

    #[test]
    fn parse_key_reads_hex_bytes_in_order() {
        assert_eq!(
            parse_key("000102030405060708090a0b0c0d0e0f").unwrap().0,
            (0..16).collect::<Vec<u8>>()
        );
        assert_eq!(
            parse_key("0x000102030405060708090A0B0C0D0E0F").unwrap().0,
            (0..16).collect::<Vec<u8>>()
        );
        assert_eq!(parse_key("fF").unwrap().0, [0xff]);
        assert_eq!(parse_key("0x00").unwrap().0, [0]);
    }

    #[test]
    fn parse_key_rejects_everything_else() {
        for text in [
            "", "0x", "0X00", "g0", " 00", "00 ", "00_11", "-00", "+00", "0x0x00", "00:11",
        ] {
            assert_eq!(
                parse_key(text),
                Err("expected hex digits, optionally after 0x".to_owned()),
                "{text:?}"
            );
        }
        assert_eq!(
            parse_key("0x123"),
            Err("expected an even number of hex digits, two per key byte, not 3".to_owned())
        );
    }

    #[test]
    fn key_debug_hides_the_bytes() {
        let key = parse_key("a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5").unwrap();
        assert_eq!(format!("{key:?}"), "Key(<16 bytes redacted>)");
    }

    #[test]
    fn params_checks_the_key_against_the_algorithm() {
        let key = parse_key("000102030405060708090a0b0c0d0e0f").unwrap();
        let keyed = params(
            "hash",
            AlgorithmName::SipHash24,
            None,
            None,
            Some(&key),
            None,
        )
        .unwrap();
        assert_eq!(keyed.get_key(), Some(&key.0[..]));
        assert!(params("hash", AlgorithmName::SipHash24, None, None, None, None).is_ok());
        let error =
            params("hash", AlgorithmName::Sha256, None, None, Some(&key), None).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("--key: sha256 does not support the key parameter"),
            "{error}"
        );
        let short = parse_key("0001").unwrap();
        let error = params(
            "check",
            AlgorithmName::SipHash24,
            None,
            None,
            Some(&short),
            None,
        )
        .unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(
            error.to_string().contains(
                "--key: siphash-2-4 takes a key of exactly 16 bytes, not 2 (32 hex digits)"
            ),
            "{error}"
        );
    }

    #[test]
    fn params_checks_seed0_against_the_algorithm_and_the_seed() {
        let both = params(
            "hash",
            AlgorithmName::CityHash64,
            Some(5),
            Some(7),
            None,
            None,
        )
        .unwrap();
        assert_eq!((both.get_seed(), both.get_seed0()), (Some(5), Some(7)));
        for (name, seed, message) in [
            (
                AlgorithmName::CityHash64,
                None,
                "--seed0: cityhash64 takes seed0 only together with seed",
            ),
            (
                AlgorithmName::Xxh64,
                Some(5),
                "--seed0: xxh64 does not support the seed0 parameter",
            ),
            (
                AlgorithmName::Sha256,
                None,
                "--seed0: sha256 does not support the seed0 parameter",
            ),
        ] {
            let error = params("check", name, seed, Some(7), None, None).unwrap_err();
            assert_eq!(error.exit_code(), 2);
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    fn params_checks_the_length_against_the_algorithm() {
        for (name, default_digits) in [
            (AlgorithmName::Shake256, 128),
            (AlgorithmName::Shake128, 64),
            (AlgorithmName::Kt128, 64),
        ] {
            for length in [1, 32, 64, 65_536] {
                let params = params("hash", name, None, None, None, Some(length)).unwrap();
                let length = usize::try_from(length).unwrap();
                assert_eq!(params.get_output_length(), Some(length));
                assert_eq!(digest_hex_digits(name, &params), 2 * length);
            }
            let default = params("hash", name, None, None, None, None).unwrap();
            assert_eq!(digest_hex_digits(name, &default), default_digits);
            // The lengths above `u32::MAX` are above `usize::MAX` on a 32-bit
            // target, and must get the same message there as on a 64-bit one.
            for length in [0, 65_537, 1 << 32, (1 << 32) + 1, u64::MAX] {
                let error = params("check", name, None, None, None, Some(length)).unwrap_err();
                assert_eq!(error.exit_code(), 2);
                assert!(
                    error.to_string().contains(&format!(
                        "--output-length: {} takes an output length of 1 to 65536 bytes, not {length}",
                        name.algorithm().name()
                    )),
                    "{error}"
                );
            }
        }
        let error =
            params("hash", AlgorithmName::Sha3_256, None, None, None, Some(32)).unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("--output-length: sha3-256 does not support the output-length parameter"),
            "{error}"
        );
    }

    #[test]
    fn parse_output_length_accepts_only_decimal_digits() {
        assert_eq!(parse_output_length("0"), Ok(0));
        assert_eq!(parse_output_length("0032"), Ok(32));
        assert_eq!(parse_output_length("65536"), Ok(65_536));
        for text in ["", "-1", "+1", " 1", "1 ", "1_000", "0x20", "1e3", "32b"] {
            assert_eq!(
                parse_output_length(text),
                Err("expected an unsigned decimal integer".to_owned()),
                "{text:?}"
            );
        }
        assert_eq!(parse_output_length("4294967296"), Ok(1 << 32));
        assert_eq!(parse_output_length("18446744073709551615"), Ok(u64::MAX));
        for too_big in ["18446744073709551616", "184467440737095516150"] {
            assert_eq!(
                parse_output_length(too_big),
                Err("the length must be at most 18446744073709551615".to_owned()),
                "{too_big}"
            );
        }
    }

    #[test]
    fn parse_seed_accepts_decimal_and_0x_hex() {
        assert_eq!(parse_seed("0"), Ok(0));
        assert_eq!(parse_seed("007"), Ok(7));
        assert_eq!(parse_seed("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_seed("0x9E3779b185ebca8d"), Ok(0x9E37_79B1_85EB_CA8D));
        assert_eq!(parse_seed("0xffffffffffffffff"), Ok(u64::MAX));
        assert_eq!(parse_seed("0x0"), Ok(0));
    }

    #[test]
    fn parse_seed_rejects_everything_else() {
        for text in [
            "", "-1", "+1", " 1", "1 ", "1_000", "0x", "0X10", "0x-1", "0x+1", "abc", "1e3", "0b1",
            "0o7", "x10",
        ] {
            assert!(parse_seed(text).is_err(), "{text:?}");
        }
        for text in ["18446744073709551616", "0x10000000000000000"] {
            assert_eq!(
                parse_seed(text),
                Err("the seed must be at most 18446744073709551615".to_owned()),
                "{text:?}"
            );
        }
    }
}
