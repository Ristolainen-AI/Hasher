//! XXH3 as specified in the xxHash fast digest algorithm specification, sections
//! "XXH3 Algorithm Overview" to "XXH3 Algorithm Description (for large inputs)",
//! with the default secret and any 64-bit seed: the reference library's
//! `XXH3_64bits_withSeed` and `XXH3_128bits_withSeed`. The small- and
//! medium-input algorithms read the default secret and mix the seed in
//! directly; inputs longer than `MIDSIZE_MAX` bytes use a secret derived from
//! the default secret and the seed (`derive_secret`), which with seed 0 is the
//! default secret unchanged. The derived secret is never stored: stripes and
//! scrambles compute its aligned words on the fly (`aligned_secret_word`), and
//! the unaligned reads at finalize build it on the stack (`LargeSecret`).
//! See the implementation guides at repository paths `docs/xxh3-64.md` and
//! `docs/xxh3-128.md`.
//!
//! A caller-supplied secret of `SECRET_LEN_MIN` to `SECRET_LEN_MAX` bytes
//! replaces the default secret for every input length, with seed 0: the
//! reference's `XXH3_64bits_withSecret` and `XXH3_128bits_withSecret`. It is
//! kept on the heap (`Stream::custom`), and its stripes run in
//! `Accumulators::consume_custom` with the block length, scramble offset,
//! last-stripe offset and high-merge offset computed from its length; the
//! default and seeded paths keep their constants. A state with a custom
//! secret always runs the portable code.
//!
//! The secret, the accumulator and stripe logic, the medium-input mixing step,
//! the final merge, the streaming state and the parts where the XXH3-64 result
//! is the low half of the XXH3-128 result (1 to 3 bytes, and the low merge of
//! large inputs) are shared by both widths; items used by one width only are
//! gated on that width's feature.
//!
//! With the `simd` feature, `with_simd(true)` hands whole stripes (steps 2-1
//! and 2-2, everything between the input buffer and the last stripe) to the
//! NEON back end in `simd::xxh3_aarch64` on AArch64 and to the SSE2 back end in
//! `simd::xxh3_x86_64` on x86-64; inputs of at most `MIDSIZE_MAX` bytes, the
//! last stripe and the final merges always run here.

use crate::UpdateError;
// The accelerated back end exists only with the `simd` feature on AArch64
// (NEON) and x86-64 (SSE2); each architecture's token is imported as `Vector`.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::Neon as Vector;
#[cfg(all(feature = "simd", target_arch = "x86_64"))]
use crate::simd::Sse2 as Vector;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) fn accelerated() -> bool {
    Vector::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
pub(crate) fn accelerated() -> bool {
    false
}

pub(crate) const PRIME32_1: u64 = 0x9E37_79B1;
const PRIME32_2: u64 = 0x85EB_CA77;
const PRIME32_3: u64 = 0xC2B2_AE3D;
const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;
const PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;
const PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

const SECRET_LEN: usize = 192;

/// The default secret, section "Seed and Secret". It is always read little-endian.
const SECRET: [u8; SECRET_LEN] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

/// The largest input hashed by the small- and medium-input algorithms.
const MIDSIZE_MAX: usize = 240;
/// The smallest secret the specification allows; the 129-240 byte case reads
/// its last segment relative to it.
const SECRET_SIZE_MIN: usize = 136;
const MIDSIZE_START_OFFSET: usize = 3;
const MIDSIZE_LAST_OFFSET: usize = SECRET_SIZE_MIN - 17;

pub(crate) const STRIPE_LEN: usize = 64;
/// Each stripe of a block reads the secret 8 bytes further on.
pub(crate) const SECRET_CONSUME_RATE: usize = 8;
/// 16 stripes, so a block is 1024 bytes.
pub(crate) const STRIPES_PER_BLOCK: usize = (SECRET_LEN - STRIPE_LEN) / SECRET_CONSUME_RATE;
pub(crate) const SCRAMBLE_SECRET_OFFSET: usize = SECRET_LEN - STRIPE_LEN;
/// The shortest run of stripes handed to the accelerated back end (NEON or
/// SSE2).
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
const SIMD_MIN_LEN: usize = SIMD_MIN_STRIPES * STRIPE_LEN;
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
const SIMD_MIN_STRIPES: usize = 16;
/// The secret as little-endian words, as the accelerated back ends take it.
#[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SECRET_WORDS: usize = SECRET_LEN / 8;
/// The last stripe reads the secret this many bytes before the scramble key
/// (`XXH_SECRET_LASTACC_START`), at `secret.len() - STRIPE_LEN - 7`.
const LAST_STRIPE_SECRET_START: usize = 7;
/// The merge for the 64-bit result, which is also the low half of the
/// 128-bit one (`XXH_SECRET_MERGEACCS_START`); the high half of the 128-bit
/// result merges at `secret.len() - STRIPE_LEN - 11`.
const MERGE_LOW_SECRET_OFFSET: usize = 11;

/// The shortest caller-supplied secret, the reference's `XXH3_SECRET_SIZE_MIN`.
pub(crate) const SECRET_LEN_MIN: usize = SECRET_SIZE_MIN;
/// The longest caller-supplied secret. The reference sets no upper bound;
/// this one is the project's.
pub(crate) const SECRET_LEN_MAX: usize = 4096;

/// Large-input step 1.
const INITIAL_ACCUMULATORS: [u64; 8] = [
    PRIME32_3, PRIME64_1, PRIME64_2, PRIME64_3, PRIME64_4, PRIME32_2, PRIME64_5, PRIME32_1,
];

/// Holds whole stripes; larger than `MIDSIZE_MAX`, so every small or medium
/// input is still entirely buffered at finalize.
const BUFFER_LEN: usize = 4 * STRIPE_LEN;

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("four XXH3 bytes"),
    )
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("eight XXH3 bytes"),
    )
}

fn secret_u64(offset: usize) -> u64 {
    read_u64(&SECRET, offset)
}

/// A caller-supplied secret (used with seed 0), or `None` for the default
/// secret with the state's seed. The secret is behind a thin pointer, so it
/// adds one word to the state.
type CustomSecret = Option<Box<Box<[u8]>>>;

/// The secret for large inputs with `seed`, section "Seed and Secret"
/// (`XXH3_initCustomSecret` in the reference): each 16-byte segment of the
/// default secret, read as two little-endian 64-bit words, gets the seed added
/// to the first word and subtracted from the second. With seed 0 this is the
/// default secret, which is what the reference uses for seed 0.
fn derive_secret(seed: u64) -> [u8; SECRET_LEN] {
    let mut secret = SECRET;
    for (i, segment) in secret.chunks_exact_mut(16).enumerate() {
        let low = secret_u64(16 * i).wrapping_add(seed);
        let high = secret_u64(16 * i + 8).wrapping_sub(seed);
        segment[..8].copy_from_slice(&low.to_le_bytes());
        segment[8..].copy_from_slice(&high.to_le_bytes());
    }
    secret
}

/// The 128-bit product of `a` and `b`, with its halves combined by xor.
fn mul128_fold64(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    (product as u64) ^ ((product >> 64) as u64)
}

/// `avalanche` of section "Final Mixing Step".
fn avalanche(mut x: u64) -> u64 {
    x ^= x >> 37;
    x = x.wrapping_mul(PRIME_MX1);
    x ^ (x >> 32)
}

/// `avalanche_XXH64` of section "Final Mixing Step".
fn avalanche_xxh64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(PRIME64_2);
    x ^= x >> 29;
    x = x.wrapping_mul(PRIME64_3);
    x ^ (x >> 32)
}

/// `mixStep` of the medium-input algorithm: 16 input bytes at `data` against
/// 16 secret bytes at `secret_offset`.
#[inline(always)]
fn mix16(data: &[u8], secret: &[u8], secret_offset: usize, seed: u64) -> u64 {
    mul128_fold64(
        read_u64(data, 0) ^ read_u64(secret, secret_offset).wrapping_add(seed),
        read_u64(data, 8) ^ read_u64(secret, secret_offset + 8).wrapping_sub(seed),
    )
}

/// The secret word at the 8-byte-aligned `offset` of the secret derived from
/// `seed` (`derive_secret`), computed without building that secret: word `k`
/// of the default secret plus the seed for even `k`, minus the seed for odd
/// `k`. With `SEEDED` false it is the default secret's word, as for seed 0.
#[inline(always)]
fn aligned_secret_word<const SEEDED: bool>(offset: usize, seed: u64) -> u64 {
    debug_assert_eq!(offset % 8, 0);
    let word = secret_u64(offset);
    if !SEEDED {
        word
    } else if offset.is_multiple_of(16) {
        word.wrapping_add(seed)
    } else {
        word.wrapping_sub(seed)
    }
}

/// The secret for the unaligned reads at the end of a large input (the last
/// stripe and the final merges): the default secret for seed 0, the derived
/// secret, built on the stack once per finalize, for another seed, or the
/// caller-supplied secret.
enum LargeSecret<'a> {
    Default,
    Derived([u8; SECRET_LEN]),
    Custom(&'a [u8]),
}

impl LargeSecret<'_> {
    fn new(seed: u64) -> Self {
        if seed == 0 {
            Self::Default
        } else {
            Self::Derived(derive_secret(seed))
        }
    }

    #[cfg(test)]
    fn bytes(&self) -> &[u8] {
        self.with(|secret| secret)
    }

    /// Runs `f` on the secret. `f` is inlined once for the constant default
    /// secret, once for a derived one and once for a caller-supplied one, so
    /// seed 0 reads the constant as it would without seed support, and the
    /// offsets computed from the secret's length are constants for the
    /// default and derived secrets.
    #[inline(always)]
    fn with<'s, R>(&'s self, f: impl FnOnce(&'s [u8]) -> R) -> R {
        match self {
            Self::Default => f(&SECRET),
            Self::Derived(secret) => f(secret),
            Self::Custom(secret) => f(secret),
        }
    }
}

/// The eight large-input accumulators and the position within the current block.
/// The secret is not stored: stripes read it through `aligned_secret_word`.
struct Accumulators {
    lanes: [u64; 8],
    /// A `u32`, not a `usize`, so that the stream with its secret pointer
    /// still fits the `Hasher` size bound; the loops work on a `usize` copy.
    stripes_in_block: u32,
    /// The accelerated back end for whole stripes, chosen once by
    /// `with_simd`; `None` runs the portable steps.
    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    back_end: Option<Vector>,
}

impl Accumulators {
    fn new() -> Self {
        Self {
            lanes: INITIAL_ACCUMULATORS,
            stripes_in_block: 0,
            #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
            back_end: None,
        }
    }

    /// Runs whole stripes that are known not to be the last stripe of the
    /// input (steps 2 and 3), scrambling after each full block. A
    /// caller-supplied secret takes `consume_custom`; otherwise seed 0 takes
    /// the default-secret path, with no per-word seed arithmetic.
    #[inline(always)]
    fn consume(&mut self, stripes: &[u8], seed: u64, custom: Option<&[u8]>) {
        if let Some(secret) = custom {
            self.consume_custom(stripes, secret);
            return;
        }
        // The accelerated back end takes every stripe of the call at once,
        // with the derived secret's words computed once per call. Below
        // `SIMD_MIN_LEN` bytes that setup costs more than it saves, and the
        // portable steps continue the same state.
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        if let Some(back_end) = self.back_end.filter(|_| stripes.len() >= SIMD_MIN_LEN) {
            let secret = std::array::from_fn(|k| aligned_secret_word::<true>(8 * k, seed));
            let mut position = self.stripes_in_block as usize;
            back_end.xxh3_consume(&mut self.lanes, &mut position, stripes, &secret);
            self.stripes_in_block = position as u32;
            return;
        }
        if seed == 0 {
            self.consume_with::<false>(stripes, 0);
        } else {
            self.consume_with::<true>(stripes, seed);
        }
    }

    fn consume_with<const SEEDED: bool>(&mut self, stripes: &[u8], seed: u64) {
        debug_assert_eq!(stripes.len() % STRIPE_LEN, 0);
        let mut position = self.stripes_in_block as usize;
        for stripe in stripes.chunks_exact(STRIPE_LEN) {
            let offset = position * SECRET_CONSUME_RATE;
            self.accumulate(stripe, |i| {
                aligned_secret_word::<SEEDED>(offset + 8 * i, seed)
            });
            position += 1;
            if position == STRIPES_PER_BLOCK {
                self.scramble(|i| {
                    aligned_secret_word::<SEEDED>(SCRAMBLE_SECRET_OFFSET + 8 * i, seed)
                });
                position = 0;
            }
        }
        self.stripes_in_block = position as u32;
    }

    /// Steps 2 and 3 with a caller-supplied `secret`: a block is
    /// `(secret.len() - STRIPE_LEN) / SECRET_CONSUME_RATE` stripes, and the
    /// scramble reads the last `STRIPE_LEN` bytes of the secret. Always
    /// portable.
    #[inline(never)]
    fn consume_custom(&mut self, stripes: &[u8], secret: &[u8]) {
        debug_assert_eq!(stripes.len() % STRIPE_LEN, 0);
        let stripes_per_block = (secret.len() - STRIPE_LEN) / SECRET_CONSUME_RATE;
        let scramble_offset = secret.len() - STRIPE_LEN;
        let mut position = self.stripes_in_block as usize;
        for stripe in stripes.chunks_exact(STRIPE_LEN) {
            let offset = position * SECRET_CONSUME_RATE;
            self.accumulate(stripe, |i| read_u64(secret, offset + 8 * i));
            position += 1;
            if position == stripes_per_block {
                self.scramble(|i| read_u64(secret, scramble_offset + 8 * i));
                position = 0;
            }
        }
        self.stripes_in_block = position as u32;
    }

    /// Step 2-1, `accumulate`: one 64-byte stripe, each lane read
    /// little-endian; lane `i` is keyed with secret word `key(i)`.
    #[inline(always)]
    fn accumulate(&mut self, stripe: &[u8], key: impl Fn(usize) -> u64) {
        for i in 0..8 {
            let value = read_u64(stripe, 8 * i);
            let keyed = value ^ key(i);
            self.lanes[i ^ 1] = self.lanes[i ^ 1].wrapping_add(value);
            self.lanes[i] = self.lanes[i].wrapping_add((keyed & 0xFFFF_FFFF) * (keyed >> 32));
        }
    }

    /// Step 2-2, `round_scramble`, with the last 64 bytes of the secret;
    /// lane `i` uses secret word `key(i)`.
    #[inline(always)]
    fn scramble(&mut self, key: impl Fn(usize) -> u64) {
        for (i, lane) in self.lanes.iter_mut().enumerate() {
            *lane ^= *lane >> 47;
            *lane ^= key(i);
            *lane = lane.wrapping_mul(PRIME32_1);
        }
    }

    /// Step 4, `XXH3_64_large`: the 64-bit result and the low half of
    /// `XXH3_128_large`.
    #[inline(always)]
    fn merge_low(&self, total_len: u64, secret: &[u8]) -> u64 {
        self.merge(
            total_len.wrapping_mul(PRIME64_1),
            secret,
            MERGE_LOW_SECRET_OFFSET,
        )
    }

    /// Step 4, `finalMerge`, over the 64 bytes of `secret` at `secret_offset`.
    #[inline(always)]
    fn merge(&self, init: u64, secret: &[u8], secret_offset: usize) -> u64 {
        let mut result = init;
        for i in 0..4 {
            result = result.wrapping_add(mul128_fold64(
                self.lanes[2 * i] ^ read_u64(secret, secret_offset + 16 * i),
                self.lanes[2 * i + 1] ^ read_u64(secret, secret_offset + 16 * i + 8),
            ));
        }
        avalanche(result)
    }
}

/// The streaming state common to the XXH3 widths.
///
/// Up to `BUFFER_LEN` bytes stay in `buffer`, so an input of at most
/// `MIDSIZE_MAX` bytes is still whole at finalize and goes to the small- and
/// medium-input algorithms. Buffered bytes reach the accumulators only when
/// later input proves that none of them is in the final 64 bytes, so the last
/// stripe is always taken at finalize. After stripes are consumed, the last 64
/// consumed bytes are in the final `STRIPE_LEN` bytes of `buffer`, for a last
/// stripe that starts before the buffered tail.
struct Stream {
    seed: u64,
    /// The caller-supplied secret, which replaces the default secret and the
    /// seed (then 0) for every input length.
    custom: CustomSecret,
    accumulators: Accumulators,
    buffer: [u8; BUFFER_LEN],
    buffer_len: usize,
    total_len: u64,
}

/// What a finished `Stream` leaves for the width-specific finalization.
enum Finished<'a> {
    /// The whole input, at most `MIDSIZE_MAX` bytes, and the caller-supplied
    /// secret, if any.
    Short(&'a [u8], Option<&'a [u8]>),
    /// The accumulators after every stripe and the last stripe, and the
    /// secret for the final merges; the input was longer than `MIDSIZE_MAX` bytes.
    Long(&'a Accumulators, LargeSecret<'a>),
}

impl Stream {
    fn new(seed: u64, custom: CustomSecret) -> Self {
        debug_assert!(custom.as_ref().is_none_or(|secret| {
            seed == 0 && (SECRET_LEN_MIN..=SECRET_LEN_MAX).contains(&secret.len())
        }));
        Self {
            seed,
            custom,
            accumulators: Accumulators::new(),
            buffer: [0; BUFFER_LEN],
            buffer_len: 0,
            total_len: 0,
        }
    }

    #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
    fn set_simd(&mut self, simd: bool) {
        // A caller-supplied secret always runs the portable code.
        if simd && self.custom.is_none() {
            self.accumulators.back_end = Vector::detect();
        }
    }

    /// No accelerated back end is compiled in: the state keeps the portable code.
    #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
    fn set_simd(&mut self, _simd: bool) {}

    #[cfg(test)]
    fn is_accelerated(&self) -> bool {
        #[cfg(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64")))]
        return self.accumulators.back_end.is_some();
        #[cfg(not(all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))))]
        return false;
    }

    fn update(&mut self, mut bytes: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(bytes.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.total_len = self
            .total_len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;

        if bytes.len() <= BUFFER_LEN - self.buffer_len {
            self.buffer[self.buffer_len..self.buffer_len + bytes.len()].copy_from_slice(bytes);
            self.buffer_len += bytes.len();
            return Ok(());
        }

        // More input follows the buffer, so all of its stripes can be consumed.
        if self.buffer_len != 0 {
            let fill = BUFFER_LEN - self.buffer_len;
            self.buffer[self.buffer_len..].copy_from_slice(&bytes[..fill]);
            self.accumulators.consume(
                &self.buffer,
                self.seed,
                self.custom.as_deref().map(|s| &**s),
            );
            self.buffer_len = 0;
            bytes = &bytes[fill..];
        }

        // `bytes` is not empty. Consume its stripes directly, keeping 1 to 64 bytes.
        if bytes.len() > BUFFER_LEN {
            let (stripes, rest) = bytes.split_at((bytes.len() - 1) / STRIPE_LEN * STRIPE_LEN);
            self.accumulators
                .consume(stripes, self.seed, self.custom.as_deref().map(|s| &**s));
            self.buffer[BUFFER_LEN - STRIPE_LEN..]
                .copy_from_slice(&stripes[stripes.len() - STRIPE_LEN..]);
            bytes = rest;
        }

        self.buffer[..bytes.len()].copy_from_slice(bytes);
        self.buffer_len = bytes.len();
        Ok(())
    }

    fn finish(&mut self) -> Finished<'_> {
        let custom = self.custom.as_deref().map(|secret| &**secret);
        if self.total_len <= MIDSIZE_MAX as u64 {
            return Finished::Short(&self.buffer[..self.buffer_len], custom);
        }
        // Step 3: the buffered stripes except the last, then the last 64 bytes.
        let mut last_stripe = [0; STRIPE_LEN];
        if self.buffer_len >= STRIPE_LEN {
            let stripes = (self.buffer_len - 1) / STRIPE_LEN;
            self.accumulators
                .consume(&self.buffer[..stripes * STRIPE_LEN], self.seed, custom);
            last_stripe
                .copy_from_slice(&self.buffer[self.buffer_len - STRIPE_LEN..self.buffer_len]);
        } else {
            let carried = STRIPE_LEN - self.buffer_len;
            last_stripe[..carried].copy_from_slice(&self.buffer[BUFFER_LEN - carried..]);
            last_stripe[carried..].copy_from_slice(&self.buffer[..self.buffer_len]);
        }
        // The last stripe's secret offset is not 8-byte aligned.
        let secret = match custom {
            Some(custom) => LargeSecret::Custom(custom),
            None => LargeSecret::new(self.seed),
        };
        let accumulators = &mut self.accumulators;
        secret.with(|bytes| {
            let offset = bytes.len() - STRIPE_LEN - LAST_STRIPE_SECRET_START;
            accumulators.accumulate(&last_stripe, |i| read_u64(bytes, offset + 8 * i))
        });
        Finished::Long(&self.accumulators, secret)
    }
}

/// The 32-bit value that the 1-3 byte case builds from the input and its length.
fn combine_1to3(input: &[u8]) -> u32 {
    let len = input.len();
    u32::from(input[len - 1])
        | ((len as u32) << 8)
        | (u32::from(input[0]) << 16)
        | (u32::from(input[len >> 1]) << 24)
}

/// `XXH3_64_1to3`, which is also the low half of `XXH3_128_1to3`.
#[inline(always)]
fn hash_1to3_low(combined: u32, secret: &[u8], seed: u64) -> u64 {
    let key = u64::from(read_u32(secret, 0) ^ read_u32(secret, 4));
    avalanche_xxh64(key.wrapping_add(seed) ^ u64::from(combined))
}

/// The seed as modified by the 4-8 byte case.
fn modified_seed_4to8(seed: u64) -> u64 {
    seed ^ (u64::from((seed as u32).swap_bytes()) << 32)
}

/// XXH3-64 with a seed and the default secret, or with a caller-supplied secret.
#[cfg(feature = "xxh3-64")]
pub(crate) struct Xxh3_64 {
    stream: Stream,
}

#[cfg(feature = "xxh3-64")]
impl Xxh3_64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            stream: Stream::new(seed, None),
        }
    }

    /// XXH3-64 with a caller-supplied `secret` of `SECRET_LEN_MIN` to
    /// `SECRET_LEN_MAX` bytes in place of the default secret, and seed 0
    /// (`XXH3_64bits_withSecret`). The secret is copied to the heap.
    pub(crate) fn with_secret(secret: &[u8]) -> Self {
        Self {
            stream: Stream::new(0, Some(Box::new(secret.into()))),
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        self.stream.set_simd(simd);
        self
    }

    /// Whether this state consumes stripes with an accelerated back end.
    #[cfg(test)]
    pub(crate) fn is_accelerated(&self) -> bool {
        self.stream.is_accelerated()
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        self.stream.update(bytes)
    }

    pub(crate) fn finalize(mut self) -> u64 {
        let (total_len, seed) = (self.stream.total_len, self.stream.seed);
        match self.stream.finish() {
            Finished::Short(input, Some(secret)) => hash_short_64(input, secret, 0),
            // Seed 0 gets its own inlined copy, with the seed folded away.
            Finished::Short(input, None) if seed == 0 => hash_short_64(input, &SECRET, 0),
            Finished::Short(input, None) => hash_short_64(input, &SECRET, seed),
            Finished::Long(accumulators, secret) => {
                secret.with(|secret| accumulators.merge_low(total_len, secret))
            }
        }
    }
}

/// XXH3-64 of an input of at most `MIDSIZE_MAX` bytes with `secret` (the
/// default secret, or a caller-supplied one with seed 0).
#[cfg(feature = "xxh3-64")]
#[inline(always)]
fn hash_short_64(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let secret_u64 = |offset| read_u64(secret, offset);
    let len = input.len();
    let len64 = len as u64;
    match len {
        // XXH3_64_empty.
        0 => avalanche_xxh64(seed ^ secret_u64(56) ^ secret_u64(64)),
        // XXH3_64_1to3.
        1..=3 => hash_1to3_low(combine_1to3(input), secret, seed),
        // XXH3_64_4to8.
        4..=8 => {
            let first = u64::from(read_u32(input, 0));
            let last = u64::from(read_u32(input, len - 4));
            let combined = last | (first << 32);
            let mut value =
                (secret_u64(8) ^ secret_u64(16)).wrapping_sub(modified_seed_4to8(seed)) ^ combined;
            value ^= value.rotate_left(49) ^ value.rotate_left(24);
            value = value.wrapping_mul(PRIME_MX2);
            value ^= (value >> 35).wrapping_add(len64);
            value = value.wrapping_mul(PRIME_MX2);
            value ^ (value >> 28)
        }
        // XXH3_64_9to16.
        9..=16 => {
            let low = (secret_u64(24) ^ secret_u64(32)).wrapping_add(seed) ^ read_u64(input, 0);
            let high =
                (secret_u64(40) ^ secret_u64(48)).wrapping_sub(seed) ^ read_u64(input, len - 8);
            avalanche(
                len64
                    .wrapping_add(low.swap_bytes())
                    .wrapping_add(high)
                    .wrapping_add(mul128_fold64(low, high)),
            )
        }
        // Medium inputs, 17 to 128 bytes: pairs of 16-byte chunks from both ends.
        17..=128 => {
            let mut acc = len64.wrapping_mul(PRIME64_1);
            let rounds = ((len - 1) >> 5) + 1;
            for i in (0..rounds).rev() {
                acc = acc.wrapping_add(mix16(&input[16 * i..], secret, 32 * i, seed));
                acc = acc.wrapping_add(mix16(
                    &input[len - 16 * i - 16..],
                    secret,
                    32 * i + 16,
                    seed,
                ));
            }
            avalanche(acc)
        }
        // Medium inputs, 129 to 240 bytes.
        _ => {
            debug_assert!(len <= MIDSIZE_MAX);
            let mut acc = len64.wrapping_mul(PRIME64_1);
            for i in 0..8 {
                acc = acc.wrapping_add(mix16(&input[16 * i..], secret, 16 * i, seed));
            }
            acc = avalanche(acc);
            for i in 8..len / 16 {
                acc = acc.wrapping_add(mix16(
                    &input[16 * i..],
                    secret,
                    16 * (i - 8) + MIDSIZE_START_OFFSET,
                    seed,
                ));
            }
            acc = acc.wrapping_add(mix16(&input[len - 16..], secret, MIDSIZE_LAST_OFFSET, seed));
            avalanche(acc)
        }
    }
}

/// XXH3-128 with a seed and the default secret, or with a caller-supplied
/// secret. `finalize` returns the hash as
/// a `u128` whose high 64 bits are the specification's `high64` half.
#[cfg(feature = "xxh3-128")]
pub(crate) struct Xxh3_128 {
    stream: Stream,
}

#[cfg(feature = "xxh3-128")]
impl Xxh3_128 {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            stream: Stream::new(seed, None),
        }
    }

    /// XXH3-128 with a caller-supplied `secret` of `SECRET_LEN_MIN` to
    /// `SECRET_LEN_MAX` bytes in place of the default secret, and seed 0
    /// (`XXH3_128bits_withSecret`). The secret is copied to the heap.
    pub(crate) fn with_secret(secret: &[u8]) -> Self {
        Self {
            stream: Stream::new(0, Some(Box::new(secret.into()))),
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        self.stream.set_simd(simd);
        self
    }

    /// Whether this state consumes stripes with an accelerated back end.
    #[cfg(test)]
    pub(crate) fn is_accelerated(&self) -> bool {
        self.stream.is_accelerated()
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        self.stream.update(bytes)
    }

    pub(crate) fn finalize(mut self) -> u128 {
        let (total_len, seed) = (self.stream.total_len, self.stream.seed);
        let (low, high) = match self.stream.finish() {
            Finished::Short(input, Some(secret)) => hash_short_128(input, secret, 0),
            // Seed 0 gets its own inlined copy, with the seed folded away.
            Finished::Short(input, None) if seed == 0 => hash_short_128(input, &SECRET, 0),
            Finished::Short(input, None) => hash_short_128(input, &SECRET, seed),
            // XXH3_128_large.
            Finished::Long(accumulators, secret) => secret.with(|secret| {
                (
                    accumulators.merge_low(total_len, secret),
                    accumulators.merge(
                        !total_len.wrapping_mul(PRIME64_2),
                        secret,
                        secret.len() - STRIPE_LEN - MERGE_LOW_SECRET_OFFSET,
                    ),
                )
            }),
        };
        (u128::from(high) << 64) | u128::from(low)
    }
}

/// XXH3-128 of an input of at most `MIDSIZE_MAX` bytes, as `(low, high)`.
/// `secret` is the default secret, or a caller-supplied one with seed 0.
#[cfg(feature = "xxh3-128")]
#[inline(always)]
fn hash_short_128(input: &[u8], secret: &[u8], seed: u64) -> (u64, u64) {
    let secret_u64 = |offset| read_u64(secret, offset);
    let len = input.len();
    let len64 = len as u64;
    match len {
        // XXH3_128_empty.
        0 => (
            avalanche_xxh64(seed ^ secret_u64(64) ^ secret_u64(72)),
            avalanche_xxh64(seed ^ secret_u64(80) ^ secret_u64(88)),
        ),
        // XXH3_128_1to3.
        1..=3 => {
            let combined = combine_1to3(input);
            let key = u64::from(read_u32(secret, 8) ^ read_u32(secret, 12));
            let flipped = u64::from(combined.swap_bytes().rotate_left(13));
            (
                hash_1to3_low(combined, secret, seed),
                avalanche_xxh64(key.wrapping_sub(seed) ^ flipped),
            )
        }
        // XXH3_128_4to8.
        4..=8 => {
            let first = u64::from(read_u32(input, 0));
            let last = u64::from(read_u32(input, len - 4));
            let combined = first | (last << 32);
            let value =
                (secret_u64(16) ^ secret_u64(24)).wrapping_add(modified_seed_4to8(seed)) ^ combined;
            let product = u128::from(value) * u128::from(PRIME64_1.wrapping_add(len64 << 2));
            let mut low = product as u64;
            let high = ((product >> 64) as u64).wrapping_add(low << 1);
            low ^= high >> 3;
            low ^= low >> 35;
            low = low.wrapping_mul(PRIME_MX2);
            low ^= low >> 28;
            (low, avalanche(high))
        }
        // XXH3_128_9to16.
        9..=16 => {
            let first = read_u64(input, 0);
            let last = read_u64(input, len - 8);
            let val1 = (secret_u64(32) ^ secret_u64(40)).wrapping_sub(seed) ^ first ^ last;
            let val2 = (secret_u64(48) ^ secret_u64(56)).wrapping_add(seed) ^ last;
            let product = u128::from(val1) * u128::from(PRIME64_1);
            let mut low = (product as u64).wrapping_add((len64 - 1) << 54);
            let mut high = ((product >> 64) as u64)
                .wrapping_add(val2)
                .wrapping_add(u64::from(val2 as u32).wrapping_mul(PRIME32_2 - 1));
            low ^= high.swap_bytes();
            // {low, high} * PRIME64_2, a 128-by-64-bit product.
            let product = u128::from(low) * u128::from(PRIME64_2);
            low = product as u64;
            high = ((product >> 64) as u64).wrapping_add(high.wrapping_mul(PRIME64_2));
            (avalanche(low), avalanche(high))
        }
        // Medium inputs, 17 to 128 bytes: pairs of 16-byte chunks from both ends.
        17..=128 => {
            let mut acc = [len64.wrapping_mul(PRIME64_1), 0];
            let rounds = ((len - 1) >> 5) + 1;
            for i in (0..rounds).rev() {
                mix_two_chunks(
                    &mut acc,
                    &input[16 * i..],
                    &input[len - 16 * i - 16..],
                    secret,
                    32 * i,
                    seed,
                );
            }
            finish_medium_128(acc, len64, seed)
        }
        // Medium inputs, 129 to 240 bytes, in 32-byte chunks.
        _ => {
            debug_assert!(len <= MIDSIZE_MAX);
            let mut acc = [len64.wrapping_mul(PRIME64_1), 0];
            for i in 0..4 {
                mix_two_chunks(
                    &mut acc,
                    &input[32 * i..],
                    &input[32 * i + 16..],
                    secret,
                    32 * i,
                    seed,
                );
            }
            acc = acc.map(avalanche);
            for i in 4..len / 32 {
                mix_two_chunks(
                    &mut acc,
                    &input[32 * i..],
                    &input[32 * i + 16..],
                    secret,
                    32 * (i - 4) + MIDSIZE_START_OFFSET,
                    seed,
                );
            }
            // The halves are swapped and the seed negated for the last chunk.
            mix_two_chunks(
                &mut acc,
                &input[len - 16..],
                &input[len - 32..],
                secret,
                MIDSIZE_LAST_OFFSET - 16,
                0u64.wrapping_sub(seed),
            );
            finish_medium_128(acc, len64, seed)
        }
    }
}

/// `mixTwoChunks`: 16 bytes at `first` and 16 at `second` against 32 secret
/// bytes at `secret_offset`.
#[cfg(feature = "xxh3-128")]
#[inline(always)]
fn mix_two_chunks(
    acc: &mut [u64; 2],
    first: &[u8],
    second: &[u8],
    secret: &[u8],
    secret_offset: usize,
    seed: u64,
) {
    acc[0] = acc[0].wrapping_add(mix16(first, secret, secret_offset, seed));
    acc[1] = acc[1].wrapping_add(mix16(second, secret, secret_offset + 16, seed));
    acc[0] ^= read_u64(second, 0).wrapping_add(read_u64(second, 8));
    acc[1] ^= read_u64(first, 0).wrapping_add(read_u64(first, 8));
}

/// `XXH3_128_17to240`, as `(low, high)`.
#[cfg(feature = "xxh3-128")]
fn finish_medium_128(acc: [u64; 2], len64: u64, seed: u64) -> (u64, u64) {
    let low = acc[0].wrapping_add(acc[1]);
    let high = acc[0]
        .wrapping_mul(PRIME64_1)
        .wrapping_add(acc[1].wrapping_mul(PRIME64_4))
        .wrapping_add(len64.wrapping_sub(seed).wrapping_mul(PRIME64_2));
    (avalanche(low), 0u64.wrapping_sub(avalanche(high)))
}

/// Checks shared by the unit tests of the accelerated back ends: the portable
/// steps 2-1 and 2-2 written out lane by lane, and a comparison of a back
/// end's `xxh3_consume` against them.
#[cfg(all(
    test,
    all(feature = "simd", any(target_arch = "aarch64", target_arch = "x86_64"))
))]
pub(crate) mod back_end_tests {
    use super::{SECRET_WORDS, STRIPE_LEN};

    fn words(seed: u64) -> [u64; SECRET_WORDS] {
        let mut x = seed;
        std::array::from_fn(|_| {
            x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            x ^ (x >> 29)
        })
    }

    /// The portable steps 2-1 and 2-2, written out lane by lane.
    fn portable(lanes: &mut [u64; 8], position: &mut usize, stripes: &[u8], secret: &[u64]) {
        for stripe in stripes.chunks_exact(STRIPE_LEN) {
            for i in 0..8 {
                let value = u64::from_le_bytes(stripe[8 * i..8 * i + 8].try_into().unwrap());
                let keyed = value ^ secret[*position + i];
                lanes[i ^ 1] = lanes[i ^ 1].wrapping_add(value);
                lanes[i] = lanes[i].wrapping_add((keyed & 0xFFFF_FFFF) * (keyed >> 32));
            }
            *position += 1;
            if *position == 16 {
                for (i, lane) in lanes.iter_mut().enumerate() {
                    *lane ^= *lane >> 47;
                    *lane ^= secret[16 + i];
                    *lane = lane.wrapping_mul(0x9E37_79B1);
                }
                *position = 0;
            }
        }
    }

    /// `consume` (a back end's `xxh3_consume`) leaves the same lanes and
    /// block position as the portable steps, from every position within a
    /// block, for runs of stripes around block boundaries and several
    /// secrets and accumulators.
    pub(crate) fn check_consume(
        consume: impl Fn(&mut [u64; 8], &mut usize, &[u8], &[u64; SECRET_WORDS]),
    ) {
        let input: Vec<u8> = (0..40 * STRIPE_LEN)
            .map(|i| (i as u8).wrapping_mul(151) ^ (i >> 8) as u8)
            .collect();
        for secret_seed in [7, 0x9E37_79B1, u64::MAX] {
            let secret = words(secret_seed);
            for start in 0..16 {
                for count in [0, 1, 2, 15, 16, 17, 31, 32, 33, 40] {
                    let stripes = &input[..count * STRIPE_LEN];
                    let initial: [u64; 8] =
                        std::array::from_fn(|i| words(i as u64 ^ secret_seed)[i]);
                    let (mut expected, mut expected_position) = (initial, start);
                    portable(&mut expected, &mut expected_position, stripes, &secret);
                    let (mut lanes, mut position) = (initial, start);
                    consume(&mut lanes, &mut position, stripes, &secret);
                    assert_eq!(
                        lanes, expected,
                        "secret {secret_seed:#x}, start {start}, {count} stripes"
                    );
                    assert_eq!(position, expected_position);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sets the length one byte below the limit through `stream`, then checks
    /// that `update` accepts one byte and rejects the next without changing state.
    fn check_rejects_overflow<T>(
        mut xxh: T,
        stream: fn(&mut T) -> &mut Stream,
        update: fn(&mut T, &[u8]) -> Result<(), UpdateError>,
    ) {
        stream(&mut xxh).total_len = u64::MAX - 1;
        assert_eq!(update(&mut xxh, b"a"), Ok(()));
        assert_eq!(stream(&mut xxh).total_len, u64::MAX);
        let lanes = stream(&mut xxh).accumulators.lanes;
        assert_eq!(update(&mut xxh, b"b"), Err(UpdateError::InputTooLong));
        let state = stream(&mut xxh);
        assert_eq!(state.total_len, u64::MAX);
        assert_eq!(state.accumulators.lanes, lanes);
        assert_eq!(state.accumulators.stripes_in_block, 0);
        assert_eq!(state.buffer_len, 1);
        assert_eq!(&state.buffer[..2], &[b'a', 0]);
    }

    #[test]
    fn derived_secret_with_seed_0_is_the_default_secret() {
        assert_eq!(derive_secret(0), SECRET);
        assert_ne!(derive_secret(1), SECRET);
        assert_eq!(LargeSecret::new(0).bytes(), &SECRET[..]);
    }

    #[test]
    fn aligned_secret_words_equal_the_derived_secret() {
        for seed in [0, 1, 0x9E37_79B1, 0x9E37_79B1_85EB_CA8D, u64::MAX] {
            let derived = derive_secret(seed);
            assert_eq!(LargeSecret::new(seed).bytes(), &derived[..]);
            for offset in (0..SECRET_LEN).step_by(8) {
                assert_eq!(
                    aligned_secret_word::<true>(offset, seed),
                    read_u64(&derived, offset),
                    "seed {seed:#x}, offset {offset}"
                );
                assert_eq!(
                    aligned_secret_word::<false>(offset, seed),
                    secret_u64(offset)
                );
            }
        }
    }

    #[cfg(feature = "xxh3-64")]
    #[test]
    fn xxh3_64_custom_secret_keeps_the_portable_code() {
        let secret = [7; SECRET_LEN_MIN];
        assert!(
            !Xxh3_64::with_secret(&secret)
                .with_simd(true)
                .is_accelerated()
        );
        assert_eq!(
            Xxh3_64::new(0).with_simd(true).is_accelerated(),
            accelerated()
        );
    }

    #[cfg(feature = "xxh3-128")]
    #[test]
    fn xxh3_128_custom_secret_keeps_the_portable_code() {
        let secret = [7; SECRET_LEN_MAX];
        assert!(
            !Xxh3_128::with_secret(&secret)
                .with_simd(true)
                .is_accelerated()
        );
        assert_eq!(
            Xxh3_128::new(0).with_simd(true).is_accelerated(),
            accelerated()
        );
    }

    #[cfg(feature = "xxh3-64")]
    #[test]
    fn xxh3_64_rejects_an_unrepresentable_length_without_updating_state() {
        check_rejects_overflow(Xxh3_64::new(0), |xxh| &mut xxh.stream, Xxh3_64::update);
    }

    #[cfg(feature = "xxh3-128")]
    #[test]
    fn xxh3_128_rejects_an_unrepresentable_length_without_updating_state() {
        check_rejects_overflow(Xxh3_128::new(0), |xxh| &mut xxh.stream, Xxh3_128::update);
    }
}
