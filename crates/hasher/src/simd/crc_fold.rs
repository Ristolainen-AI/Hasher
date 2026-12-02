//! The architecture-neutral half of the carry-less-multiply CRC back ends:
//! the fold constants, computed at compile time from the polynomial, and the
//! [`Crc64`] trait over which both architectures' CRC-64 folding loops are
//! generic. `crc_pmull_aarch64.rs` (ARMv8 `PMULL`) and `crc_clmul_x86_64.rs`
//! (x86 `PCLMULQDQ`) hold the loops, the AArch64 one for CRC-64/NVME,
//! CRC-64/XZ, CRC-32 and CRC-32C and the x86-64 one for CRC-64/NVME,
//! CRC-64/XZ and CRC-32; this module has no `unsafe` and no instruction.
//!
//! The method is the folding of Gopal et al., "Fast CRC Computation for
//! Generic Polynomials Using PCLMULQDQ Instruction" (Intel, 2009), derived
//! here for the reflected 64-bit register of `crc.rs`.
//!
//! Notation. In the reflected order bit `i` of a 64-bit word holds the
//! coefficient of `x^(63 - i)`, and bit `j` of a 128-bit word that of
//! `x^(127 - j)`. Sixteen message bytes read as a little-endian `u128` are
//! therefore the polynomial `A = H * x^64 + L`, where the low 64 bits `H` hold
//! the first eight bytes and the high 64 bits `L` the next eight. The register
//! after a message `M` from register `r` is `(r * x^(8n) + M * x^64) mod P`,
//! which is `M * x^64 mod P` with `r` added into the first eight bytes of `M`.
//!
//! Folding. A 16-byte block `A` that is followed by `d` more 16-byte blocks
//! and then by the rest of the message contributes `A * x^(128d)` to the
//! polynomial of the message from those `d` blocks on. Modulo `P` that is
//! `H * (x^(128d + 64) mod P) + L * (x^(128d) mod P)`, two products of
//! degree below 128, so `A` can be replaced by them and added into the block
//! `d` places on without changing the CRC. The carry-less product of two
//! reflected 64-bit words is the reflected 128-bit product times `x` (the
//! degrees add to `126 - k` at bit `k`), so the constants are taken one power
//! lower: `x^(128d + 63) mod P` for `H` and `x^(128d - 1) mod P` for `L`.
//!
//! The loops keep `LANES` accumulators of 16 bytes, one per block of a
//! `16 * LANES`-byte stride, and fold each by `d = LANES` per stride. At the
//! end, accumulator `i` is folded by `d = LANES - 1 - i` into the last one,
//! the remaining whole 16-byte blocks are folded in by `d = 1`, and the final
//! 128-bit remainder and the last 0 to 15 bytes go through the portable
//! table loop from a zero register: that gives `A * x^64 mod P` and then
//! continues it over the tail, which is the register of the whole input.
//! Inputs shorter than one stride use one accumulator, and inputs shorter
//! than 16 bytes go to the table loop directly.
//!
//! The two CRC-64s differ only in the polynomial, so one folding loop per
//! architecture serves both: it is generic over a [`Crc64`], whose polynomial
//! and portable tables are associated constants, and is monomorphised for
//! each, so every constant is still an immediate of its own instance. Every
//! fold constant is computed at compile time from the polynomial; the unit
//! tests check each, for both polynomials, against `crc::x_pow_8n_mod64` and
//! `crc::mul_mod64`.
//!
//! A reflected 32-bit CRC folds the same way, with nothing changed but the
//! constants. Its register after `M` is `M * x^32 mod P`, so `r` is added into
//! the first four bytes, and the portable 32-bit table loop over the 128-bit
//! remainder gives `A * x^32 mod P`. Its constants have degree below 32: the
//! same powers `x^(128d + 63)` and `x^(128d - 1)` modulo the 32-bit `P`, in
//! the reflected 32-bit order (bit `i` is `x^(31 - i)`), become reflected
//! 64-bit words when shifted into the high half (bit `i + 32` is
//! `x^(31 - i)`), so the products and the loops are those of the 64-bit case
//! ([`fold_table32`]); the unit tests check them against `crc::x_pow_8n_mod32`
//! and `crc::mul_mod32`. CRC-32 has them on both architectures
//! ([`CRC32_FOLD`]), CRC-32C only on AArch64 ([`CRC32C_FOLD`]): x86-64 runs
//! CRC-32C with the SSE4.2 `CRC32` instruction and does not fold it.

#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
use crate::crc;

/// Accumulators of the main loop. Eight (a 128-byte stride) measured about
/// seven times the single-accumulator speed on Apple silicon; more measured
/// faster still at large inputs but slower between 200 bytes and 1 KB. The
/// x86-64 loop uses the same count, unmeasured.
pub(crate) const LANES: usize = 8;

/// Bytes per stride of the main loop.
pub(crate) const STRIDE: usize = 16 * LANES;

/// `x^k mod P` in the reflected order, one multiplication by `x` per step.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
const fn x_pow_mod(k: u32, polynomial: u64) -> u64 {
    let mut register: u64 = 1 << 63; // x^0
    let mut step = 0;
    while step < k {
        register = (register >> 1) ^ (polynomial & 0u64.wrapping_sub(register & 1));
        step += 1;
    }
    register
}

/// The constants that fold a 16-byte block over `d` further 16-byte blocks:
/// `[x^(128d + 63) mod P, x^(128d - 1) mod P]`, for the first and the second
/// eight bytes of the block.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
const fn fold_constants(d: u32, polynomial: u64) -> [u64; 2] {
    [
        x_pow_mod(128 * d + 63, polynomial),
        x_pow_mod(128 * d - 1, polynomial),
    ]
}

/// `fold_table(P)[d]` folds a block over `d` blocks, for `d` from 1 to
/// `LANES`; entry 0 is unused.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
const fn fold_table(polynomial: u64) -> [[u64; 2]; LANES + 1] {
    let mut table = [[0; 2]; LANES + 1];
    let mut d = 1;
    while d <= LANES {
        table[d] = fold_constants(d as u32, polynomial);
        d += 1;
    }
    table
}

/// A reflected CRC-64 the folding loops compute: its polynomial, the
/// slicing-by-8 tables of its portable code, which run the inputs shorter
/// than 16 bytes, the final remainder and the tail, and the fold constants,
/// generated at compile time from the polynomial.
#[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
pub(crate) trait Crc64 {
    /// The reflected polynomial.
    const POLYNOMIAL: u64;
    /// The algorithm module's tables for `POLYNOMIAL`.
    const TABLES: &'static crc::Tables64;
    /// `FOLD[d]` folds a block over `d` blocks, for `d` from 1 to `LANES`;
    /// `FOLD[0]` is unused.
    const FOLD: [[u64; 2]; LANES + 1] = fold_table(Self::POLYNOMIAL);
}

/// CRC-64/NVME.
#[cfg(feature = "crc64-nvme")]
pub(crate) enum Nvme {}

#[cfg(feature = "crc64-nvme")]
impl Crc64 for Nvme {
    const POLYNOMIAL: u64 = crate::crc64_nvme::POLYNOMIAL;
    const TABLES: &'static crc::Tables64 = &crate::crc64_nvme::TABLES;
}

/// CRC-64/XZ.
#[cfg(feature = "crc64-xz")]
pub(crate) enum Xz {}

#[cfg(feature = "crc64-xz")]
impl Crc64 for Xz {
    const POLYNOMIAL: u64 = crate::crc64_xz::POLYNOMIAL;
    const TABLES: &'static crc::Tables64 = &crate::crc64_xz::TABLES;
}

/// `x^k mod P` for a reflected 32-bit polynomial, in the reflected 32-bit
/// order, one multiplication by `x` per step.
#[cfg(any(feature = "crc32", all(target_arch = "aarch64", feature = "crc32c")))]
const fn x_pow_mod32(k: u32, polynomial: u32) -> u32 {
    let mut register: u32 = 1 << 31; // x^0
    let mut step = 0;
    while step < k {
        register = (register >> 1) ^ (polynomial & 0u32.wrapping_sub(register & 1));
        step += 1;
    }
    register
}

/// The CRC-32 (IEEE) fold constants, `fold_table32` of its polynomial.
#[cfg(feature = "crc32")]
pub(crate) const CRC32_FOLD: [[u64; 2]; LANES + 1] = fold_table32(crate::crc32::POLYNOMIAL);

/// The CRC-32C (Castagnoli) fold constants, `fold_table32` of its
/// polynomial.
#[cfg(all(target_arch = "aarch64", feature = "crc32c"))]
pub(crate) const CRC32C_FOLD: [[u64; 2]; LANES + 1] = fold_table32(crate::crc32c::POLYNOMIAL);

/// The fold constants of a reflected 32-bit CRC: `fold_table32(P)[d]` is
/// `[x^(128d + 63) mod P, x^(128d - 1) mod P]` as reflected 64-bit words, the
/// 32-bit residue in the high half, for `d` from 1 to `LANES`; entry 0 is
/// unused.
#[cfg(any(feature = "crc32", all(target_arch = "aarch64", feature = "crc32c")))]
const fn fold_table32(polynomial: u32) -> [[u64; 2]; LANES + 1] {
    let mut table = [[0; 2]; LANES + 1];
    let mut d = 1;
    while d <= LANES {
        let d32 = d as u32;
        table[d] = [
            (x_pow_mod32(128 * d32 + 63, polynomial) as u64) << 32,
            (x_pow_mod32(128 * d32 - 1, polynomial) as u64) << 32,
        ];
        d += 1;
    }
    table
}

/// The checks the folding loops run, each given the loop as a function of the
/// register and the bytes, and the checks of the constants, which need no
/// instruction. The width-agnostic checks take the register widened to `u64`,
/// the reference the loop must equal, and the register width as a mask.
#[cfg(test)]
pub(crate) mod tests {
    use super::{LANES, STRIDE};
    use crate::crc::{self, tests as helpers};
    use crate::{Algorithm, Execution, Hasher, Params};

    #[cfg(feature = "crc64-nvme")]
    use super::Nvme;
    #[cfg(feature = "crc64-xz")]
    use super::Xz;
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    use super::{Crc64, x_pow_mod};

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn bitwise<C: Crc64>(register: u64, bytes: &[u8]) -> u64 {
        crc::update_reflected64(register, C::POLYNOMIAL, bytes)
    }

    /// `x^1` in the reflected order.
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    const X: u64 = 1 << 62;

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn x_pow_mod_agrees_with_the_square_and_multiply_powers<C: Crc64>() {
        for bytes in [0, 1, 2, 7, 8, 9, 16, 17, 64, 128, 129, 300] {
            assert_eq!(
                x_pow_mod(8 * bytes, C::POLYNOMIAL),
                crc::x_pow_8n_mod64(u64::from(bytes), C::POLYNOMIAL),
                "x^(8 * {bytes})"
            );
        }
    }

    /// Each constant times `x` is the power of `x` for whole bytes that the
    /// fold over `d` blocks stands for: `x^(128d + 64)` and `x^(128d)`.
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    fn fold_constants_are_the_powers_of_x_one_below_the_distance<C: Crc64>() {
        for (d, [first, second]) in C::FOLD.iter().copied().enumerate().skip(1) {
            let d = d as u64;
            assert_eq!(
                crc::mul_mod64(first, X, C::POLYNOMIAL),
                crc::x_pow_8n_mod64(16 * d + 8, C::POLYNOMIAL),
                "first, d = {d}"
            );
            assert_eq!(
                crc::mul_mod64(second, X, C::POLYNOMIAL),
                crc::x_pow_8n_mod64(16 * d, C::POLYNOMIAL),
                "second, d = {d}"
            );
        }
        assert_eq!(C::FOLD[0], [0, 0]);
        assert_eq!(C::FOLD.len(), LANES + 1);
    }

    /// Every length to 600 from several registers against `reference`, and
    /// the catalogue check value `check` with the modules' convention (start
    /// at all ones, invert at the end).
    pub(crate) fn check_raw_register(
        instructions: impl Fn(u64, &[u8]) -> u64,
        reference: impl Fn(u64, &[u8]) -> u64,
        mask: u64,
        check: u64,
    ) {
        let input = helpers::random_bytes(13, 600);
        let registers = [
            0,
            !0,
            0x0123_4567_89ab_cdef,
            0x8000_0000_0000_0001,
            0xdead_beef_f00d_cafe,
            0x5a5a_a5a5_3c3c_c3c3,
            0x8000_0000_8000_0001,
        ];
        for register in registers.map(|register| register & mask) {
            for len in 0..=600 {
                assert_eq!(
                    instructions(register, &input[..len]),
                    reference(register, &input[..len]),
                    "register {register:#x}, length {len}"
                );
            }
        }
        assert_eq!(!instructions(mask, b"123456789") & mask, check);
    }

    /// Both sides of every 16-byte, stride and multi-stride boundary, from
    /// several registers and from every start offset in a 16-byte block, so
    /// the blocks the loop reads begin at any address.
    pub(crate) fn check_boundaries(
        instructions: impl Fn(u64, &[u8]) -> u64,
        reference: impl Fn(u64, &[u8]) -> u64,
        mask: u64,
    ) {
        let input = helpers::random_bytes(17, 8 * STRIDE + 64 + 16);
        let boundaries = [16, 32, 64, 128, 256, 2 * STRIDE, 3 * STRIDE, 8 * STRIDE];
        let mut lengths = Vec::new();
        for boundary in boundaries.into_iter().chain([STRIDE - 16, STRIDE]) {
            lengths.extend([boundary - 1, boundary, boundary + 1]);
            lengths.extend([boundary + 15, boundary + 16, boundary + 17]);
        }
        for register in [0, !0, 0x7766_5544_3322_1100].map(|register| register & mask) {
            for start in 0..16 {
                for &len in &lengths {
                    let bytes = &input[start..start + len];
                    assert_eq!(
                        instructions(register, bytes),
                        reference(register, bytes),
                        "register {register:#x}, start {start}, length {len}"
                    );
                }
            }
        }
    }

    /// Long inputs against the table loop `tables`, from several registers,
    /// in one call and carried across calls of uneven sizes.
    pub(crate) fn check_long_inputs(
        instructions: impl Fn(u64, &[u8]) -> u64,
        tables: impl Fn(u64, &[u8]) -> u64,
        mask: u64,
    ) {
        for (seed, len) in [(21, 4097), (22, 65_543), (23, 300_000)] {
            let input = helpers::random_bytes(seed, len);
            for register in [0, !0, 0x1357_9bdf_2468_ace0].map(|register| register & mask) {
                let expected = tables(register, &input);
                assert_eq!(
                    instructions(register, &input),
                    expected,
                    "register {register:#x}, length {len}"
                );
                let carried = input.chunks(1031).fold(register, &instructions);
                assert_eq!(
                    carried, expected,
                    "register {register:#x}, length {len}, carried"
                );
            }
        }
    }

    /// Every length to 600 from several registers against the bitwise loop,
    /// and the catalogue check value `check` with the modules' convention.
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    pub(crate) fn instructions_update_the_raw_register<C: Crc64>(
        instructions: impl Fn(u64, &[u8]) -> u64,
        check: u64,
    ) {
        check_raw_register(instructions, bitwise::<C>, !0, check);
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    pub(crate) fn lengths_around_every_boundary<C: Crc64>(
        instructions: impl Fn(u64, &[u8]) -> u64,
    ) {
        check_boundaries(instructions, bitwise::<C>, !0);
    }

    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz"))]
    pub(crate) fn long_pseudo_random_inputs<C: Crc64>(instructions: impl Fn(u64, &[u8]) -> u64) {
        check_long_inputs(
            instructions,
            |register, bytes| crc::update64(register, C::TABLES, bytes),
            !0,
        );
    }

    /// Two updates through the `Hasher` with `Execution::simd`, split at
    /// every point of a 300-byte input, against one portable update.
    pub(crate) fn every_two_way_split_through_the_hasher(algorithm: Algorithm) {
        let input = helpers::random_bytes(29, 300);
        let digest = |execution: &Execution, head: &[u8], tail: &[u8]| {
            let mut hasher = Hasher::with_execution(algorithm, &Params::new(), execution).unwrap();
            hasher.update(head).unwrap();
            hasher.update(tail).unwrap();
            hasher.finalize().to_hex()
        };
        let want = digest(&Execution::new(), &input, &[]);
        let simd = Execution::new().simd(true);
        for split in 0..=input.len() {
            let (head, tail) = input.split_at(split);
            assert_eq!(digest(&simd, head, tail), want, "split {split}");
        }
    }

    /// The step-by-step powers of `fold_table32` against the
    /// square-and-multiply ones of `crc.rs`.
    #[cfg(any(feature = "crc32", all(target_arch = "aarch64", feature = "crc32c")))]
    fn x_pow_mod32_agrees_with_the_square_and_multiply_powers(polynomial: u32) {
        for bytes in [0, 1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 64, 128, 129, 300] {
            assert_eq!(
                super::x_pow_mod32(8 * bytes, polynomial),
                crc::x_pow_8n_mod32(u64::from(bytes), polynomial),
                "x^(8 * {bytes})"
            );
        }
    }

    /// Each constant of a reflected 32-bit CRC is a 32-bit residue in the high half, and the
    /// residue times `x` is the power of `x` for whole bytes that the fold
    /// over `d` blocks stands for: `x^(128d + 64)` and `x^(128d)`. The powers
    /// are also checked against the bitwise loop: the register a single
    /// `x^0` coefficient leaves from a zero register after `8n - 32` more
    /// zero bits is `x^(8n) mod P` read as `M * x^32`.
    #[cfg(any(feature = "crc32", all(target_arch = "aarch64", feature = "crc32c")))]
    fn fold_constants32_are_the_powers_of_x_one_below_the_distance(
        polynomial: u32,
        fold: [[u64; 2]; LANES + 1],
    ) {
        /// `x^1` in the reflected 32-bit order.
        const X32: u32 = 1 << 30;
        // `x^(8n) mod P` by the bitwise loop: in a message of `n - 3` bytes
        // whose first byte is `0x80` (bit 7, the lowest coefficient of the
        // byte, since the reflected order reads bit 0 first) and the rest
        // zero, `M = x^(8(n - 4))`, and the register is `M * x^32 mod P`.
        let bitwise_power = |bytes: usize| {
            let mut message = vec![0; bytes - 3];
            message[0] = 0x80;
            crc::update_reflected(0, polynomial, &message)
        };
        for (d, [first, second]) in fold.iter().copied().enumerate().skip(1) {
            assert_eq!(first & 0xffff_ffff, 0, "first, d = {d}");
            assert_eq!(second & 0xffff_ffff, 0, "second, d = {d}");
            let (first, second) = ((first >> 32) as u32, (second >> 32) as u32);
            let d = d as u64;
            let want_first = crc::x_pow_8n_mod32(16 * d + 8, polynomial);
            let want_second = crc::x_pow_8n_mod32(16 * d, polynomial);
            assert_eq!(
                crc::mul_mod32(first, X32, polynomial),
                want_first,
                "first, d = {d}"
            );
            assert_eq!(
                crc::mul_mod32(second, X32, polynomial),
                want_second,
                "second, d = {d}"
            );
            assert_eq!(
                bitwise_power(16 * d as usize + 8),
                want_first,
                "bitwise first, d = {d}"
            );
            assert_eq!(
                bitwise_power(16 * d as usize),
                want_second,
                "bitwise second, d = {d}"
            );
        }
        assert_eq!(fold[0], [0, 0]);
        assert_eq!(fold.len(), LANES + 1);
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_x_pow_mod32_agrees_with_the_square_and_multiply_powers() {
        x_pow_mod32_agrees_with_the_square_and_multiply_powers(crate::crc32::POLYNOMIAL);
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_fold_constants_are_the_powers_of_x_one_below_the_distance() {
        fold_constants32_are_the_powers_of_x_one_below_the_distance(
            crate::crc32::POLYNOMIAL,
            super::CRC32_FOLD,
        );
    }

    #[cfg(all(target_arch = "aarch64", feature = "crc32c"))]
    #[test]
    fn crc32c_x_pow_mod32_agrees_with_the_square_and_multiply_powers() {
        x_pow_mod32_agrees_with_the_square_and_multiply_powers(crate::crc32c::POLYNOMIAL);
    }

    #[cfg(all(target_arch = "aarch64", feature = "crc32c"))]
    #[test]
    fn crc32c_fold_constants_are_the_powers_of_x_one_below_the_distance() {
        fold_constants32_are_the_powers_of_x_one_below_the_distance(
            crate::crc32c::POLYNOMIAL,
            super::CRC32C_FOLD,
        );
    }

    /// The two 32-bit CRCs share the loop but not a constant.
    #[cfg(all(target_arch = "aarch64", feature = "crc32", feature = "crc32c"))]
    #[test]
    fn crc32c_fold_constants_differ_from_crc32() {
        for d in 1..=LANES {
            assert_ne!(super::CRC32C_FOLD[d], super::CRC32_FOLD[d], "d = {d}");
        }
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_x_pow_mod_agrees_with_the_square_and_multiply_powers() {
        x_pow_mod_agrees_with_the_square_and_multiply_powers::<Nvme>();
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_fold_constants_are_the_powers_of_x_one_below_the_distance() {
        fold_constants_are_the_powers_of_x_one_below_the_distance::<Nvme>();
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_x_pow_mod_agrees_with_the_square_and_multiply_powers() {
        x_pow_mod_agrees_with_the_square_and_multiply_powers::<Xz>();
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_fold_constants_are_the_powers_of_x_one_below_the_distance() {
        fold_constants_are_the_powers_of_x_one_below_the_distance::<Xz>();
    }

    /// The two CRCs share the loops but not a constant.
    #[cfg(all(feature = "crc64-nvme", feature = "crc64-xz"))]
    #[test]
    fn crc64_xz_fold_constants_differ_from_crc64_nvme() {
        for d in 1..=LANES {
            assert_ne!(Xz::FOLD[d], Nvme::FOLD[d], "d = {d}");
        }
    }
}
