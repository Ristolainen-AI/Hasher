//! CRC-64/NVME (reflected polynomial `0x9a6c9329ac4bc9b5`), CRC-64/XZ
//! (reflected polynomial `0xc96c5795d7870f42`), CRC-32 (IEEE, reflected
//! polynomial `0xedb88320`) and CRC-32C (Castagnoli, reflected polynomial
//! `0x82f63b78`) by carry-less multiplication with the ARMv8 `PMULL`
//! instruction (FEAT_PMULL).
//!
//! The folding method, its notation and the fold constants are in
//! `crc_fold.rs`, which the x86-64 back end (`crc_clmul_x86_64.rs`) shares;
//! this module is the loop with the AArch64 instructions. One loop serves the
//! four CRCs: it is generic over a [`Fold`], whose fold constants are the
//! only thing that differs, and is monomorphised for each. It folds every
//! whole 16-byte block of the input into one 128-bit remainder and returns
//! it; the reduction of that remainder to the register and the last 0 to 15
//! bytes run outside, in the safe callers: the CRC-64s with their portable
//! table loop, CRC-32 and CRC-32C with the ARMv8 CRC32 instructions when the
//! CPU has them and their table loop otherwise (`crc32_aarch64.rs`). A
//! reflected 32-bit CRC folds exactly as the 64-bit ones do, with constants
//! of degree below 32 held in the high half of each 64-bit lane; its
//! register, widened to `u64`, enters the first four bytes of the message
//! instead of eight, which is the same XOR into lane 0.
//!
//! The data enters as values (`u128::from_le_bytes` over `chunks_exact`), so
//! the only `unsafe` is the one call into the `#[target_feature]` function
//! after the CPU check, shared by the four CRCs.

use std::arch::aarch64::{
    uint64x2_t, veorq_u64, vgetq_lane_u64, vmull_p64, vreinterpretq_p128_u64,
    vreinterpretq_u64_p128,
};

use super::Aes;
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
use super::crc_fold::Crc64;
#[cfg(feature = "crc64-nvme")]
use super::crc_fold::Nvme;
#[cfg(feature = "crc64-xz")]
use super::crc_fold::Xz;
use super::crc_fold::{LANES, STRIDE};
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
use crate::crc;

/// A reflected CRC the loop folds: only its fold constants.
pub(crate) trait Fold {
    /// `FOLD[d]` folds a block over `d` blocks, for `d` from 1 to `LANES`;
    /// `FOLD[0]` is unused.
    const FOLD: [[u64; 2]; LANES + 1];
}

#[cfg(feature = "crc64-nvme")]
impl Fold for Nvme {
    const FOLD: [[u64; 2]; LANES + 1] = <Nvme as Crc64>::FOLD;
}

#[cfg(feature = "crc64-xz")]
impl Fold for Xz {
    const FOLD: [[u64; 2]; LANES + 1] = <Xz as Crc64>::FOLD;
}

/// CRC-32 (IEEE).
#[cfg(feature = "crc32")]
pub(crate) enum Ieee {}

#[cfg(feature = "crc32")]
impl Fold for Ieee {
    const FOLD: [[u64; 2]; LANES + 1] = super::crc_fold::CRC32_FOLD;
}

/// CRC-32C (Castagnoli).
#[cfg(feature = "crc32c")]
pub(crate) enum Castagnoli {}

#[cfg(feature = "crc32c")]
impl Fold for Castagnoli {
    const FOLD: [[u64; 2]; LANES + 1] = super::crc_fold::CRC32C_FOLD;
}

impl Aes {
    /// The CRC-64/NVME register after `bytes`, starting from `register`.
    #[cfg(feature = "crc64-nvme")]
    pub(crate) fn crc64_nvme(self, register: u64, bytes: &[u8]) -> u64 {
        self.crc64::<Nvme>(register, bytes)
    }

    /// The CRC-64/XZ register after `bytes`, starting from `register`.
    #[cfg(feature = "crc64-xz")]
    pub(crate) fn crc64_xz(self, register: u64, bytes: &[u8]) -> u64 {
        self.crc64::<Xz>(register, bytes)
    }

    /// The register of the CRC-64 `C` after `bytes`, starting from
    /// `register`: the fold of the whole 16-byte blocks, then the table loop
    /// over the remainder from a zero register (which gives
    /// `remainder * x^64 mod P`) and over the last 0 to 15 bytes.
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    #[inline]
    fn crc64<C: Crc64 + Fold>(self, register: u64, bytes: &[u8]) -> u64 {
        if bytes.len() < 16 {
            return crc::update64(register, C::TABLES, bytes);
        }
        let remainder = self.fold::<C>(register, bytes);
        let register = crc::update64(0, C::TABLES, &remainder.to_le_bytes());
        crc::update64(register, C::TABLES, tail(bytes))
    }

    /// The 128-bit remainder of the CRC-32 (IEEE) message `bytes` with the
    /// register `register` added into its first four bytes, over every whole
    /// 16-byte block of `bytes`; the caller continues it over [`tail`].
    /// `bytes` must hold at least 16 bytes.
    #[cfg(feature = "crc32")]
    pub(crate) fn fold_crc32(self, register: u32, bytes: &[u8]) -> u128 {
        self.fold::<Ieee>(u64::from(register), bytes)
    }

    /// [`Aes::fold_crc32`] for CRC-32C (Castagnoli).
    #[cfg(feature = "crc32c")]
    pub(crate) fn fold_crc32c(self, register: u32, bytes: &[u8]) -> u128 {
        self.fold::<Castagnoli>(u64::from(register), bytes)
    }

    /// The 128-bit remainder of the CRC `C` over the whole 16-byte blocks of
    /// `bytes`, with `register` added into the first bytes. `bytes` must hold
    /// at least 16 bytes.
    #[inline]
    fn fold<C: Fold>(self, register: u64, bytes: &[u8]) -> u128 {
        assert!(bytes.len() >= 16, "the fold needs one 16-byte block");
        // SAFETY: `update_register` needs the `aes` target feature. `self` is
        // an `Aes`, which only `Aes::detect` constructs, and only after
        // `is_aarch64_feature_detected!` returned true for both `"aes"` and
        // `"pmull"` on this CPU; Rust's AArch64 `aes` target feature stands
        // for FEAT_AES together with FEAT_PMULL, and `vmull_p64` requires
        // exactly it. `neon` is part of the AArch64 baseline and is implied
        // by `aes`. The function's body is safe code, for each of the CRCs.
        unsafe { update_register::<C>(register, bytes) }
    }
}

/// The last 0 to 15 bytes of `bytes`, which the fold leaves for the caller.
#[inline]
pub(crate) fn tail(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.len() - bytes.len() % 16..]
}

/// The 16 bytes of `block` as a vector, the first eight in lane 0.
#[inline]
#[target_feature(enable = "aes")]
fn load(block: &[u8]) -> uint64x2_t {
    vreinterpretq_u64_p128(u128::from_le_bytes(block.try_into().expect("16 bytes")))
}

/// `block` folded by the constants `k`: the 128-bit sum of the carry-less
/// products of its lanes with `k[0]` and `k[1]`.
#[inline]
#[target_feature(enable = "aes")]
fn fold(block: uint64x2_t, k: [u64; 2]) -> uint64x2_t {
    let first = vmull_p64(vgetq_lane_u64::<0>(block), k[0]);
    let second = vmull_p64(vgetq_lane_u64::<1>(block), k[1]);
    veorq_u64(
        vreinterpretq_u64_p128(first),
        vreinterpretq_u64_p128(second),
    )
}

#[target_feature(enable = "aes")]
fn update_register<C: Fold>(register: u64, bytes: &[u8]) -> u128 {
    // The register enters as the first eight bytes of the message (a 32-bit
    // register, zero-extended, as the first four).
    let start = vreinterpretq_u64_p128(u128::from(register));
    if bytes.len() < STRIDE {
        let (first, rest) = bytes.split_at(16);
        let first = veorq_u64(load(first), start);
        return finish::<C>(first, rest);
    }
    let mut strides = bytes.chunks_exact(STRIDE);
    let mut lanes = [vreinterpretq_u64_p128(0); LANES];
    let first = strides.next().expect("one stride");
    for (lane, block) in lanes.iter_mut().zip(first.chunks_exact(16)) {
        *lane = load(block);
    }
    lanes[0] = veorq_u64(lanes[0], start);
    for stride in &mut strides {
        for (lane, block) in lanes.iter_mut().zip(stride.chunks_exact(16)) {
            *lane = veorq_u64(fold(*lane, C::FOLD[LANES]), load(block));
        }
    }
    let (last, earlier) = lanes.split_last().expect("LANES > 0");
    let mut remainder = *last;
    for (index, &lane) in earlier.iter().enumerate() {
        remainder = veorq_u64(remainder, fold(lane, C::FOLD[LANES - 1 - index]));
    }
    finish::<C>(remainder, strides.remainder())
}

/// The 128-bit remainder `remainder` of everything before `rest`, with the
/// whole 16-byte blocks of `rest` folded in.
#[inline]
#[target_feature(enable = "aes")]
fn finish<C: Fold>(mut remainder: uint64x2_t, rest: &[u8]) -> u128 {
    for block in rest.chunks_exact(16) {
        remainder = veorq_u64(fold(remainder, C::FOLD[1]), load(block));
    }
    vreinterpretq_p128_u64(remainder)
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use super::super::crc_fold::{Crc64, tests as fold};
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use super::Aes;

    #[cfg(feature = "crc64-nvme")]
    use super::Nvme;
    #[cfg(feature = "crc64-xz")]
    use super::Xz;
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use crate::Algorithm;

    /// The carry-less multiply instructions, which every Apple-silicon CPU
    /// has.
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn detect() -> Option<Aes> {
        let aes = Aes::detect();
        if cfg!(target_os = "macos") {
            assert!(aes.is_some(), "Apple silicon has the PMULL instructions");
        }
        aes
    }

    /// The fold leaves exactly the bytes after the last whole 16-byte block.
    #[test]
    fn tail_is_the_bytes_after_the_last_whole_block() {
        let bytes = [0u8; 70];
        for len in 0..=70 {
            assert_eq!(super::tail(&bytes[..len]).len(), len % 16, "length {len}");
        }
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn instructions_update_the_raw_register<C: Crc64 + super::Fold>(check: u64) {
        let Some(aes) = detect() else { return };
        fold::instructions_update_the_raw_register::<C>(|r, b| aes.crc64::<C>(r, b), check);
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn lengths_around_every_boundary<C: Crc64 + super::Fold>() {
        let Some(aes) = detect() else { return };
        fold::lengths_around_every_boundary::<C>(|r, b| aes.crc64::<C>(r, b));
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn long_pseudo_random_inputs<C: Crc64 + super::Fold>() {
        let Some(aes) = detect() else { return };
        fold::long_pseudo_random_inputs::<C>(|r, b| aes.crc64::<C>(r, b));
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
        detect();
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
        detect();
        fold::every_two_way_split_through_the_hasher(Algorithm::Crc64Xz);
    }
}
