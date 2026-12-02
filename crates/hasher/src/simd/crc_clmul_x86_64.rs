//! CRC-64/NVME (reflected polynomial `0x9a6c9329ac4bc9b5`), CRC-64/XZ
//! (reflected polynomial `0xc96c5795d7870f42`) and CRC-32 (IEEE, reflected
//! polynomial `0xedb88320`) by carry-less multiplication with the x86
//! `PCLMULQDQ` instruction.
//!
//! The folding method, its notation and the fold constants are in
//! `crc_fold.rs`, which the AArch64 CRC-64 back end shares; this module is
//! the same loop with the x86-64 instructions. `_mm_clmulepi64_si128` with
//! immediate `0x00` multiplies the low 64-bit lanes of its operands and with
//! `0x11` the high ones, which is `vmull_p64` of lane 0 and of lane 1 on
//! AArch64, so the constants and the result are the same.
//!
//! One loop serves the three CRCs: it is generic over a [`Fold`], whose fold
//! constants and portable table loop are the only things that differ, and is
//! monomorphised for each. A reflected 32-bit CRC folds exactly as the 64-bit
//! ones do, with constants of degree below 32 held in the high half of each
//! 64-bit lane (`crc_fold.rs`); its register, widened to `u64`, enters the
//! first four bytes of the message instead of eight, which is the same XOR
//! into lane 0, and the final 128-bit remainder and the tail go through its
//! own 32-bit table loop. The SSE4.2 `CRC32` instruction computes only the
//! Castagnoli polynomial, so CRC-32 folds instead.
//!
//! The data enters as values: each 16-byte block is two `u64::from_le_bytes`
//! over `chunks_exact`, put into a vector with `_mm_set_epi64x`, and the
//! remainder leaves through `_mm_cvtsi128_si64` and `_mm_unpackhi_epi64`, so
//! nothing is loaded or stored through a pointer and the only `unsafe` is
//! the one call into the `#[target_feature]` function after the CPU check,
//! shared by the three CRCs. Every instruction used is PCLMULQDQ or SSE2;
//! none needs SSE4.1 or AVX.

use std::arch::x86_64::{
    __m128i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_set_epi64x, _mm_setzero_si128,
    _mm_unpackhi_epi64, _mm_xor_si128,
};

use super::Pclmulqdq;
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
use super::crc_fold::Crc64;
#[cfg(feature = "crc64-nvme")]
use super::crc_fold::Nvme;
#[cfg(feature = "crc64-xz")]
use super::crc_fold::Xz;
use super::crc_fold::{LANES, STRIDE};
use crate::crc;

/// A reflected CRC the loop computes: its fold constants and the portable
/// table loop that runs inputs shorter than 16 bytes, the final remainder
/// and the tail, with the register widened to `u64` (a 32-bit register in
/// the low half).
pub(crate) trait Fold {
    /// `FOLD[d]` folds a block over `d` blocks, for `d` from 1 to `LANES`;
    /// `FOLD[0]` is unused.
    const FOLD: [[u64; 2]; LANES + 1];
    /// The register after `bytes`, starting from `register`, by the table
    /// loop.
    fn tables(register: u64, bytes: &[u8]) -> u64;
}

#[cfg(feature = "crc64-nvme")]
impl Fold for Nvme {
    const FOLD: [[u64; 2]; LANES + 1] = <Nvme as Crc64>::FOLD;
    fn tables(register: u64, bytes: &[u8]) -> u64 {
        crc::update64(register, Nvme::TABLES, bytes)
    }
}

#[cfg(feature = "crc64-xz")]
impl Fold for Xz {
    const FOLD: [[u64; 2]; LANES + 1] = <Xz as Crc64>::FOLD;
    fn tables(register: u64, bytes: &[u8]) -> u64 {
        crc::update64(register, Xz::TABLES, bytes)
    }
}

/// CRC-32 (IEEE).
#[cfg(feature = "crc32")]
pub(crate) enum Ieee {}

#[cfg(feature = "crc32")]
impl Fold for Ieee {
    const FOLD: [[u64; 2]; LANES + 1] = super::crc_fold::CRC32_FOLD;
    fn tables(register: u64, bytes: &[u8]) -> u64 {
        // The register is a widened `u32`, so the cast loses nothing.
        u64::from(crc::update32(register as u32, &crate::crc32::TABLES, bytes))
    }
}

impl Pclmulqdq {
    /// The CRC-64/NVME register after `bytes`, starting from `register`.
    #[cfg(feature = "crc64-nvme")]
    pub(crate) fn crc64_nvme(self, register: u64, bytes: &[u8]) -> u64 {
        self.fold::<Nvme>(register, bytes)
    }

    /// The CRC-64/XZ register after `bytes`, starting from `register`.
    #[cfg(feature = "crc64-xz")]
    pub(crate) fn crc64_xz(self, register: u64, bytes: &[u8]) -> u64 {
        self.fold::<Xz>(register, bytes)
    }

    /// The CRC-32 (IEEE) register after `bytes`, starting from `register`.
    #[cfg(feature = "crc32")]
    pub(crate) fn crc32(self, register: u32, bytes: &[u8]) -> u32 {
        // `Ieee::tables` keeps a widened `u32` within 32 bits, and the fold
        // only feeds the table loop, so the result fits.
        self.fold::<Ieee>(u64::from(register), bytes) as u32
    }

    /// The register of the CRC `C` after `bytes`, starting from `register`.
    #[inline]
    fn fold<C: Fold>(self, register: u64, bytes: &[u8]) -> u64 {
        // SAFETY: `update_register` needs the `pclmulqdq` and `sse2` target
        // features. `self` is a `Pclmulqdq`, which only `Pclmulqdq::detect`
        // constructs, and only after `is_x86_feature_detected!` returned true
        // for both `"pclmulqdq"` and `"sse2"` on this CPU. The function
        // executes only PCLMULQDQ and SSE2 instructions, and its body is safe
        // code.
        unsafe { update_register::<C>(register, bytes) }
    }
}

/// The vector of the two 64-bit lanes `low` (lane 0) and `high` (lane 1).
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn pair(low: u64, high: u64) -> __m128i {
    _mm_set_epi64x(high as i64, low as i64)
}

/// The 16 bytes of `block` as a vector, the first eight in lane 0.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn load(block: &[u8]) -> __m128i {
    let (low, high) = block.split_at(8);
    pair(
        u64::from_le_bytes(low.try_into().expect("eight bytes")),
        u64::from_le_bytes(high.try_into().expect("eight bytes")),
    )
}

/// `block` folded by the constants `k`: the 128-bit sum of the carry-less
/// products of its lanes with `k[0]` and `k[1]`.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn fold(block: __m128i, k: [u64; 2]) -> __m128i {
    let k = pair(k[0], k[1]);
    let first = _mm_clmulepi64_si128::<0x00>(block, k);
    let second = _mm_clmulepi64_si128::<0x11>(block, k);
    _mm_xor_si128(first, second)
}

/// The 16 bytes of `vector`, lane 0 first, each lane little-endian.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn to_le_bytes(vector: __m128i) -> [u8; 16] {
    let low = _mm_cvtsi128_si64(vector) as u64;
    let high = _mm_cvtsi128_si64(_mm_unpackhi_epi64(vector, vector)) as u64;
    (u128::from(low) | (u128::from(high) << 64)).to_le_bytes()
}

#[target_feature(enable = "pclmulqdq,sse2")]
fn update_register<C: Fold>(register: u64, bytes: &[u8]) -> u64 {
    if bytes.len() < 16 {
        return C::tables(register, bytes);
    }
    // The register enters as the first eight bytes of the message (a 32-bit
    // register, zero-extended, as the first four).
    let start = pair(register, 0);
    if bytes.len() < STRIDE {
        let (first, rest) = bytes.split_at(16);
        let first = _mm_xor_si128(load(first), start);
        return finish::<C>(first, rest);
    }
    let mut strides = bytes.chunks_exact(STRIDE);
    let mut lanes = [_mm_setzero_si128(); LANES];
    let first = strides.next().expect("one stride");
    for (lane, block) in lanes.iter_mut().zip(first.chunks_exact(16)) {
        *lane = load(block);
    }
    lanes[0] = _mm_xor_si128(lanes[0], start);
    for stride in &mut strides {
        for (lane, block) in lanes.iter_mut().zip(stride.chunks_exact(16)) {
            *lane = _mm_xor_si128(fold(*lane, C::FOLD[LANES]), load(block));
        }
    }
    let (last, earlier) = lanes.split_last().expect("LANES > 0");
    let mut remainder = *last;
    for (index, &lane) in earlier.iter().enumerate() {
        remainder = _mm_xor_si128(remainder, fold(lane, C::FOLD[LANES - 1 - index]));
    }
    finish::<C>(remainder, strides.remainder())
}

/// The register after the 128-bit remainder `remainder` of everything before
/// `rest`, and then `rest`.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn finish<C: Fold>(mut remainder: __m128i, rest: &[u8]) -> u64 {
    let mut blocks = rest.chunks_exact(16);
    for block in &mut blocks {
        remainder = _mm_xor_si128(fold(remainder, C::FOLD[1]), load(block));
    }
    let register = C::tables(0, &to_le_bytes(remainder));
    C::tables(register, blocks.remainder())
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use super::super::crc_fold::tests as fold;
    use super::Pclmulqdq;
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use crate::Algorithm;

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use super::Crc64;
    #[cfg(feature = "crc64-nvme")]
    use super::Nvme;
    #[cfg(feature = "crc64-xz")]
    use super::Xz;

    /// The carry-less multiply instruction. A CPU without it skips the
    /// instruction checks; `tests/simd.rs` still compares the `Hasher` paths.
    fn detect() -> Option<Pclmulqdq> {
        Pclmulqdq::detect()
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn instructions_update_the_raw_register<C: Crc64 + super::Fold>(check: u64) {
        let Some(clmul) = detect() else { return };
        fold::instructions_update_the_raw_register::<C>(|r, b| clmul.fold::<C>(r, b), check);
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn lengths_around_every_boundary<C: Crc64 + super::Fold>() {
        let Some(clmul) = detect() else { return };
        fold::lengths_around_every_boundary::<C>(|r, b| clmul.fold::<C>(r, b));
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn long_pseudo_random_inputs<C: Crc64 + super::Fold>() {
        let Some(clmul) = detect() else { return };
        fold::long_pseudo_random_inputs::<C>(|r, b| clmul.fold::<C>(r, b));
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_instructions_update_the_raw_register() {
        instructions_update_the_raw_register::<Nvme>(0xae8b_1486_0a79_9888);
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_lengths_around_every_boundary() {
        lengths_around_every_boundary::<Nvme>();
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_long_pseudo_random_inputs() {
        long_pseudo_random_inputs::<Nvme>();
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_every_two_way_split_through_the_hasher() {
        fold::every_two_way_split_through_the_hasher(Algorithm::Crc64Nvme);
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_instructions_update_the_raw_register() {
        instructions_update_the_raw_register::<Xz>(0x995d_c9bb_df19_39fa);
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_lengths_around_every_boundary() {
        lengths_around_every_boundary::<Xz>();
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_long_pseudo_random_inputs() {
        long_pseudo_random_inputs::<Xz>();
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_every_two_way_split_through_the_hasher() {
        fold::every_two_way_split_through_the_hasher(Algorithm::Crc64Xz);
    }

    /// The CRC-32 checks: the register width, the loop through
    /// `Pclmulqdq::crc32` and the two references.
    #[cfg(feature = "crc32")]
    mod crc32 {
        use super::super::super::crc_fold::tests as fold;
        use super::detect;
        use crate::Algorithm;
        use crate::crc;
        use crate::crc32::{Crc32, POLYNOMIAL, TABLES};
        use crate::simd::Pclmulqdq;

        /// The register width.
        const MASK: u64 = 0xffff_ffff;

        fn instructions(clmul: Pclmulqdq) -> impl Fn(u64, &[u8]) -> u64 {
            move |register, bytes| u64::from(clmul.crc32(register as u32, bytes))
        }

        fn bitwise(register: u64, bytes: &[u8]) -> u64 {
            u64::from(crc::update_reflected(register as u32, POLYNOMIAL, bytes))
        }

        fn tables(register: u64, bytes: &[u8]) -> u64 {
            u64::from(crc::update32(register as u32, &TABLES, bytes))
        }

        #[test]
        fn crc32_instructions_update_the_raw_register() {
            let Some(clmul) = detect() else { return };
            fold::check_raw_register(instructions(clmul), bitwise, MASK, 0xcbf4_3926);
        }

        #[test]
        fn crc32_lengths_around_every_boundary() {
            let Some(clmul) = detect() else { return };
            fold::check_boundaries(instructions(clmul), bitwise, MASK);
        }

        #[test]
        fn crc32_long_pseudo_random_inputs() {
            let Some(clmul) = detect() else { return };
            fold::check_long_inputs(instructions(clmul), tables, MASK);
        }

        /// From a zero register, as `Crc32::partial_fn` calls it.
        #[test]
        fn crc32_zero_register_partials_equal_the_portable_partial() {
            let Some(clmul) = detect() else { return };
            let input = crc::tests::random_bytes(31, 4096 + 37);
            for len in (0..=300).chain([1023, 1024, 1025, 4096, 4096 + 37]) {
                assert_eq!(
                    clmul.crc32(0, &input[..len]),
                    Crc32::partial(&input[..len]),
                    "length {len}"
                );
            }
        }

        #[test]
        fn crc32_every_two_way_split_through_the_hasher() {
            fold::every_two_way_split_through_the_hasher(Algorithm::Crc32);
        }
    }
}
