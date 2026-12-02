//! CRC-32 (IEEE, reflected polynomial 0xEDB88320) and CRC-32C (Castagnoli,
//! reflected polynomial 0x82F63B78) with the ARMv8 CRC32 instructions.
//!
//! `CRC32X` (`__crc32d(register, value)`) and `CRC32CX` (`__crc32cd`) advance
//! a reflected CRC register past the eight bytes of `value`, least significant
//! byte first, and `CRC32B` (`__crc32b`) and `CRC32CB` (`__crc32cb`) past one
//! byte. They neither invert the register on entry nor on exit, so they are
//! exactly the raw register update of `crc::update32` and fit the modules'
//! convention (start at `!0`, invert at the end, zero register for a
//! `partial`); the unit tests below check that for several registers.
//!
//! The intrinsics take values, not pointers: eight bytes at a time come from
//! `chunks_exact(8)` and `u64::from_le_bytes`, so the only `unsafe` is the
//! call into the `#[target_feature]` function after the CPU check. One
//! dependent instruction per eight bytes; no multi-stream interleaving.
//!
//! Large inputs go faster by carry-less folding with `PMULL`
//! (`crc_pmull_aarch64.rs`), whose eight independent accumulators are not
//! bound by the latency of one dependent chain. [`Instructions`], the back
//! end the CRC-32 and CRC-32C states hold, combines the two: an update of at
//! least [`FOLD_MIN`] bytes folds its whole 16-byte blocks with `PMULL` into
//! a 128-bit remainder, and the remainder (which, run from a zero register,
//! gives the register of everything folded) and the last 0 to 15 bytes go
//! through the CRC32 instructions; shorter updates use the CRC32
//! instructions alone. A CPU with only one of the two uses that one, with
//! the portable table loop in place of the missing CRC32 instructions.
//! [`Instructions`] executes no instruction itself: it only calls the two
//! tokens' entry points, so it adds no `unsafe`.

use std::arch::aarch64::{__crc32b, __crc32cb, __crc32cd, __crc32d};

use super::Aes;
use super::crc_pmull_aarch64::tail;
use crate::crc;

/// The shortest update that [`Instructions`] folds with `PMULL` when the CPU
/// also has the CRC32 instructions; a shorter one runs the CRC32 instructions
/// alone. Without the CRC32 instructions every update of at least 16 bytes
/// folds, because the alternative is the table loop. 128 bytes, one stride:
/// on an Apple M4 Max the fold measured no faster than the CRC32 instructions
/// from 48 to 112 bytes and faster from 128 bytes up (`docs/benchmarks.md`).
pub(crate) const FOLD_MIN: usize = 128;

/// The AArch64 back end of CRC-32 and CRC-32C: the CRC32 instructions and
/// the `PMULL` folding, each when the CPU has it, and at least one of them.
/// Only [`Instructions::detect`] creates one outside the tests.
#[derive(Clone, Copy)]
pub(crate) struct Instructions {
    crc: Option<Crc>,
    pmull: Option<Aes>,
}

impl Instructions {
    /// `Some` when the running CPU has the ARMv8 CRC32 instructions, the
    /// PMULL instructions (with AES, Rust's `aes`), or both.
    pub(crate) fn detect() -> Option<Self> {
        Self::from_tokens(Crc::detect(), Aes::detect())
    }

    /// The back end of the given tokens, `None` when both are `None`.
    fn from_tokens(crc: Option<Crc>, pmull: Option<Aes>) -> Option<Self> {
        (crc.is_some() || pmull.is_some()).then_some(Self { crc, pmull })
    }

    /// The CRC-32 (IEEE) register after `bytes`, starting from `register`.
    #[cfg(feature = "crc32")]
    pub(crate) fn crc32(self, register: u32, bytes: &[u8]) -> u32 {
        self.update::<false>(register, bytes, &crate::crc32::TABLES, Aes::fold_crc32)
    }

    /// The CRC-32C (Castagnoli) register after `bytes`, starting from
    /// `register`.
    #[cfg(feature = "crc32c")]
    pub(crate) fn crc32c(self, register: u32, bytes: &[u8]) -> u32 {
        self.update::<true>(register, bytes, &crate::crc32c::TABLES, Aes::fold_crc32c)
    }

    /// The register after `bytes`: the whole 16-byte blocks folded by `fold`
    /// when the update is long enough, and the rest by [`Self::chain`].
    #[inline]
    fn update<const CASTAGNOLI: bool>(
        self,
        register: u32,
        bytes: &[u8],
        tables: &crc::Tables32,
        fold: fn(Aes, u32, &[u8]) -> u128,
    ) -> u32 {
        let min = if self.crc.is_some() { FOLD_MIN } else { 16 };
        match self.pmull {
            Some(pmull) if bytes.len() >= min => {
                // The remainder from a zero register is the register of
                // everything folded, the start register included.
                let remainder = fold(pmull, register, bytes).to_le_bytes();
                let register = self.chain::<CASTAGNOLI>(0, &remainder, tables);
                self.chain::<CASTAGNOLI>(register, tail(bytes), tables)
            }
            _ => self.chain::<CASTAGNOLI>(register, bytes, tables),
        }
    }

    /// The register after `bytes` by the CRC32 instructions, or by the table
    /// loop `tables` on a CPU without them.
    #[inline]
    fn chain<const CASTAGNOLI: bool>(
        self,
        register: u32,
        bytes: &[u8],
        tables: &crc::Tables32,
    ) -> u32 {
        match self.crc {
            Some(crc) => crc.update::<CASTAGNOLI>(register, bytes),
            None => crc::update32(register, tables, bytes),
        }
    }
}

/// Evidence that the CPU executes the ARMv8 CRC32 instructions (FEAT_CRC32).
/// Only [`Crc::detect`] creates one, after a successful runtime check.
#[derive(Clone, Copy)]
pub(crate) struct Crc(());

impl Crc {
    /// `Some` when the running CPU has the ARMv8 CRC32 instructions.
    pub(crate) fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("crc").then_some(Self(()))
    }

    /// The CRC-32 (IEEE) register after `bytes`, starting from `register`,
    /// by the CRC32 instructions alone.
    #[cfg(all(test, feature = "crc32"))]
    pub(crate) fn crc32(self, register: u32, bytes: &[u8]) -> u32 {
        self.update::<false>(register, bytes)
    }

    /// The CRC-32C (Castagnoli) register after `bytes`, starting from
    /// `register`, by the CRC32 instructions alone.
    #[cfg(all(test, feature = "crc32c"))]
    pub(crate) fn crc32c(self, register: u32, bytes: &[u8]) -> u32 {
        self.update::<true>(register, bytes)
    }

    /// The register after `bytes` with the Castagnoli instructions when
    /// `CASTAGNOLI`, and the IEEE ones otherwise.
    #[inline]
    fn update<const CASTAGNOLI: bool>(self, register: u32, bytes: &[u8]) -> u32 {
        // SAFETY: `update_register` needs the `crc` target feature. `self` is
        // a `Crc`, which only `Crc::detect` constructs, and only after
        // `is_aarch64_feature_detected!("crc")` returned true on this CPU.
        // The function's body is safe code, for either polynomial.
        unsafe { update_register::<CASTAGNOLI>(register, bytes) }
    }
}

#[target_feature(enable = "crc")]
fn update_register<const CASTAGNOLI: bool>(mut register: u32, bytes: &[u8]) -> u32 {
    let mut words = bytes.chunks_exact(8);
    for word in &mut words {
        let value = u64::from_le_bytes(word.try_into().expect("eight bytes"));
        register = if CASTAGNOLI {
            __crc32cd(register, value)
        } else {
            __crc32d(register, value)
        };
    }
    for &byte in words.remainder() {
        register = if CASTAGNOLI {
            __crc32cb(register, byte)
        } else {
            __crc32b(register, byte)
        };
    }
    register
}

// The raw-register check of the tests runs every length to 600, so it covers
// both sides of `FOLD_MIN`.
#[cfg(test)]
const _: () = assert!(FOLD_MIN < 600);

#[cfg(test)]
mod tests {
    use super::super::crc_fold::tests as fold;
    use super::{Aes, Crc, Instructions};
    use crate::crc::{self, tests as helpers};

    /// The CRC32 instructions, which every Apple-silicon CPU has.
    fn detect() -> Option<Crc> {
        let crc = Crc::detect();
        if cfg!(target_os = "macos") {
            assert!(crc.is_some(), "Apple silicon has the CRC32 instructions");
        }
        crc
    }

    /// The instructions update the raw register exactly as the bitwise
    /// reference loop does: no inversion on entry or exit, for any register.
    fn check(instructions: impl Fn(u32, &[u8]) -> u32, polynomial: u32) {
        let input = helpers::random_bytes(11, 4200);
        for register in [0, !0, 0x1234_5678, 0x8000_0001, 0xdead_beef] {
            for len in (0..=80).chain([255, 256, 257, 4095, 4096, 4200]) {
                assert_eq!(
                    instructions(register, &input[..len]),
                    crc::update_reflected(register, polynomial, &input[..len]),
                    "register {register:#x}, length {len}"
                );
            }
        }
    }

    /// Every combination of the two tokens that the CPU allows, at least one
    /// present: both, `PMULL` alone (the table loop finishes) and the CRC32
    /// instructions alone.
    fn back_ends() -> Vec<Instructions> {
        let crc = detect();
        let pmull = Aes::detect();
        if cfg!(target_os = "macos") {
            assert!(pmull.is_some(), "Apple silicon has the PMULL instructions");
        }
        [(crc, pmull), (None, pmull), (crc, None)]
            .into_iter()
            .filter_map(|(crc, pmull)| Instructions::from_tokens(crc, pmull))
            .collect()
    }

    /// The `Crc` token exists exactly when the `crc` detection name holds,
    /// and on Apple silicon, which has the CRC32 instructions, it holds, so
    /// the check is not vacuous there.
    #[test]
    fn crc_detect_requires_crc() {
        let crc = std::arch::is_aarch64_feature_detected!("crc");
        if cfg!(target_os = "macos") {
            assert!(crc, "Apple silicon has the CRC32 instructions");
        }
        assert_eq!(Crc::detect().is_some(), crc);
    }

    #[test]
    fn no_back_end_without_a_token() {
        assert!(Instructions::from_tokens(None, None).is_none());
    }

    /// The register width.
    const MASK: u64 = 0xffff_ffff;

    /// The checks of `crc_fold.rs` for one 32-bit CRC through every back
    /// end: every length to 600 (both sides of `FOLD_MIN`) from several
    /// registers, every 16-byte and stride boundary at every start offset,
    /// and long inputs in one call and carried across calls, then the zero
    /// register of `partial_fn` against the portable `partial`.
    fn check_folding(
        update: fn(Instructions, u32, &[u8]) -> u32,
        polynomial: u32,
        tables: &'static crc::Tables32,
        check_value: u64,
    ) {
        let bitwise = |register: u64, bytes: &[u8]| {
            u64::from(crc::update_reflected(register as u32, polynomial, bytes))
        };
        let table_loop =
            |register: u64, bytes: &[u8]| u64::from(crc::update32(register as u32, tables, bytes));
        for back_end in back_ends() {
            let instructions =
                |register: u64, bytes: &[u8]| u64::from(update(back_end, register as u32, bytes));
            fold::check_raw_register(instructions, bitwise, MASK, check_value);
            fold::check_boundaries(instructions, bitwise, MASK);
            fold::check_long_inputs(instructions, table_loop, MASK);
            let input = helpers::random_bytes(31, 4096 + 37);
            for len in (0..=300).chain([1023, 1024, 1025, 4096, 4096 + 37]) {
                assert_eq!(
                    update(back_end, 0, &input[..len]),
                    crc::update32(0, tables, &input[..len]),
                    "zero register, length {len}"
                );
            }
        }
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_instructions_update_the_raw_register() {
        let Some(crc) = detect() else { return };
        check(|register, bytes| crc.crc32(register, bytes), 0xedb8_8320);
        // The CRC-32/ISO-HDLC check value with the modules' convention.
        assert_eq!(!crc.crc32(!0, b"123456789"), 0xcbf4_3926);
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_instructions_update_the_raw_register() {
        let Some(crc) = detect() else { return };
        check(|register, bytes| crc.crc32c(register, bytes), 0x82f6_3b78);
        // The CRC-32/ISCSI check value with the modules' convention.
        assert_eq!(!crc.crc32c(!0, b"123456789"), 0xe306_9283);
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_folding_updates_the_raw_register() {
        check_folding(
            Instructions::crc32,
            crate::crc32::POLYNOMIAL,
            &crate::crc32::TABLES,
            0xcbf4_3926,
        );
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_folding_updates_the_raw_register() {
        check_folding(
            Instructions::crc32c,
            crate::crc32c::POLYNOMIAL,
            &crate::crc32c::TABLES,
            0xe306_9283,
        );
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_every_two_way_split_through_the_hasher() {
        fold::every_two_way_split_through_the_hasher(crate::Algorithm::Crc32);
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_every_two_way_split_through_the_hasher() {
        fold::every_two_way_split_through_the_hasher(crate::Algorithm::Crc32c);
    }
}
