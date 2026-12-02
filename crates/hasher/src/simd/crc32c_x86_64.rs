//! CRC-32C (Castagnoli, reflected polynomial 0x82F63B78) with the SSE4.2
//! `CRC32` instruction.
//!
//! `CRC32 r64, r/m64` (`_mm_crc32_u64(register, value)`) advances a
//! reflected CRC-32C register past the eight bytes of `value`, least
//! significant byte first, and `CRC32 r32, r/m8` (`_mm_crc32_u8`) past one
//! byte. Like the ARMv8 `CRC32CX` and `CRC32CB`, they neither invert the
//! register on entry nor on exit, so they are exactly the raw register
//! update of `crc::update32` and fit the modules' convention (start at `!0`,
//! invert at the end, zero register for a `partial`); the unit tests below
//! check that for several registers. The instruction computes only the
//! Castagnoli polynomial, so CRC-32 (IEEE) has no back end on x86-64.
//!
//! The intrinsics take values, not pointers: eight bytes at a time come from
//! `chunks_exact(8)` and `u64::from_le_bytes`, so the only `unsafe` is the
//! call into the `#[target_feature]` function after the CPU check. One
//! dependent instruction per eight bytes; no multi-stream interleaving or
//! carry-less folding.

use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

use super::Sse42;

impl Sse42 {
    /// The CRC-32C (Castagnoli) register after `bytes`, starting from `register`.
    pub(crate) fn crc32c(self, register: u32, bytes: &[u8]) -> u32 {
        // SAFETY: `update_register` needs the `sse4.2` target feature, which
        // in rustc also enables `sse4.1`, `ssse3`, `sse3` and `sse2`. `self`
        // is an `Sse42`, which only `Sse42::detect` constructs, and only
        // after `is_x86_feature_detected!` returned true for all five on
        // this CPU; the `CRC32` instruction is part of SSE4.2. The function's
        // body is safe code.
        unsafe { update_register(register, bytes) }
    }
}

#[target_feature(enable = "sse4.2")]
fn update_register(register: u32, bytes: &[u8]) -> u32 {
    let mut words = bytes.chunks_exact(8);
    let mut wide = u64::from(register);
    for word in &mut words {
        wide = _mm_crc32_u64(
            wide,
            u64::from_le_bytes(word.try_into().expect("eight bytes")),
        );
    }
    // `_mm_crc32_u64` zero-extends the 32-bit register into its result.
    let mut register = wide as u32;
    for &byte in words.remainder() {
        register = _mm_crc32_u8(register, byte);
    }
    register
}

#[cfg(test)]
mod tests {
    use super::Sse42;
    use crate::crc::{self, tests as helpers};

    /// The instructions update the raw register exactly as the bitwise
    /// reference loop does: no inversion on entry or exit, for any register,
    /// and from every start offset in an eight-byte word.
    #[test]
    fn crc32c_instructions_update_the_raw_register() {
        let Some(sse42) = Sse42::detect() else { return };
        let input = helpers::random_bytes(11, 4208);
        for register in [0, !0, 0x1234_5678, 0x8000_0001, 0xdead_beef] {
            for start in 0..8 {
                for len in (0..=80).chain([255, 256, 257, 4095, 4096, 4200]) {
                    let bytes = &input[start..start + len];
                    assert_eq!(
                        sse42.crc32c(register, bytes),
                        crc::update_reflected(register, 0x82f6_3b78, bytes),
                        "register {register:#x}, start {start}, length {len}"
                    );
                }
            }
        }
        // The CRC-32/ISCSI check value with the modules' convention.
        assert_eq!(!sse42.crc32c(!0, b"123456789"), 0xe306_9283);
    }
}
