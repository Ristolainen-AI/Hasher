//! Accelerated back ends, compiled only with the `simd` feature.
//!
//! These are the only modules of the crate that may contain `unsafe`. Each
//! back end aims for exactly one `unsafe` block: the call from ordinary code
//! into its `#[target_feature]` function, made only after a runtime CPU check,
//! with a `SAFETY:` comment stating why the instruction set is present. The
//! portable code in the algorithm modules stays the reference and the default;
//! a back end runs only when the caller asks for it through
//! [`crate::Execution::simd`].
//!
//! The back ends are for AArch64 (`*_aarch64.rs`) and x86-64
//! (`*_x86_64.rs`); on any other architecture, including 32-bit x86, this
//! module is empty.

// SHA-256 and SHA-224 with the ARMv8 SHA-2 instructions.
#[cfg(all(target_arch = "aarch64", any(feature = "sha256", feature = "sha224")))]
#[allow(unsafe_code)]
pub(crate) mod sha256_aarch64;

// SHA-1 with the ARMv8 SHA-1 instructions.
#[cfg(all(target_arch = "aarch64", feature = "sha1"))]
#[allow(unsafe_code)]
pub(crate) mod sha1_aarch64;

// SHA-512, SHA-384, SHA-512/256 and SHA-512/224 with the ARMv8.2 SHA-512
// instructions.
#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224"
    )
))]
#[allow(unsafe_code)]
pub(crate) mod sha512_aarch64;

// CRC-32 and CRC-32C with the ARMv8 CRC32 instructions, and the choice
// between them and the PMULL folding of `crc_pmull_aarch64`.
#[cfg(all(target_arch = "aarch64", any(feature = "crc32", feature = "crc32c")))]
#[allow(unsafe_code)]
pub(crate) mod crc32_aarch64;

// CRC-64/NVME, CRC-64/XZ, CRC-32 and CRC-32C by carry-less multiplication
// with the ARMv8 PMULL instruction, one loop for the four.
#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "crc32",
        feature = "crc32c"
    )
))]
#[allow(unsafe_code)]
pub(crate) mod crc_pmull_aarch64;

// The fold constants and the `Crc64` trait the AArch64 and x86-64 CRC-64
// folding loops share, and the CRC-32 and CRC-32C fold constants of the
// 32-bit loops. It has no `unsafe` and no instruction.
#[cfg(any(
    all(
        any(target_arch = "aarch64", target_arch = "x86_64"),
        any(feature = "crc64-nvme", feature = "crc64-xz")
    ),
    all(target_arch = "x86_64", feature = "crc32"),
    all(target_arch = "aarch64", any(feature = "crc32", feature = "crc32c"))
))]
pub(crate) mod crc_fold;

// CRC-64/NVME, CRC-64/XZ and CRC-32 (IEEE) by carry-less multiplication
// with the x86 PCLMULQDQ instruction, one loop for the three.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "crc64-nvme", feature = "crc64-xz", feature = "crc32")
))]
#[allow(unsafe_code)]
pub(crate) mod crc_clmul_x86_64;

// CRC-32C with the SSE4.2 CRC32 instruction, which computes only the
// Castagnoli polynomial.
#[cfg(all(target_arch = "x86_64", feature = "crc32c"))]
#[allow(unsafe_code)]
pub(crate) mod crc32c_x86_64;

// BLAKE3 with NEON, four chunks at a time.
#[cfg(all(target_arch = "aarch64", feature = "blake3"))]
#[allow(unsafe_code)]
pub(crate) mod blake3_aarch64;

// XXH3-64 and XXH3-128 stripe accumulation and scrambling with NEON.
#[cfg(all(
    target_arch = "aarch64",
    any(feature = "xxh3-64", feature = "xxh3-128")
))]
#[allow(unsafe_code)]
pub(crate) mod xxh3_aarch64;

// BLAKE3 with SSE2, four chunks at a time.
#[cfg(all(target_arch = "x86_64", feature = "blake3"))]
#[allow(unsafe_code)]
pub(crate) mod blake3_x86_64;

// XXH3-64 and XXH3-128 stripe accumulation and scrambling with SSE2.
#[cfg(all(target_arch = "x86_64", any(feature = "xxh3-64", feature = "xxh3-128")))]
#[allow(unsafe_code)]
pub(crate) mod xxh3_x86_64;

/// Evidence that the CPU executes the ARMv8 Cryptographic Extension SHA-1 and
/// SHA-256 instructions. Only [`Sha2::detect`] creates one, after a successful
/// runtime check. Rust's AArch64 target feature `sha2` (and the
/// `is_aarch64_feature_detected!("sha2")` name) stands for both FEAT_SHA1 and
/// FEAT_SHA256, and the SHA-1 and SHA-256 intrinsics both require exactly it,
/// so one token serves `sha1_aarch64` and `sha256_aarch64`.
#[cfg(all(
    target_arch = "aarch64",
    any(feature = "sha1", feature = "sha256", feature = "sha224")
))]
#[derive(Clone, Copy)]
pub(crate) struct Sha2(());

#[cfg(all(
    target_arch = "aarch64",
    any(feature = "sha1", feature = "sha256", feature = "sha224")
))]
impl Sha2 {
    /// `Some` when the running CPU has the ARMv8 SHA-1 and SHA-2 instructions.
    pub(crate) fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("sha2").then_some(Self(()))
    }
}

/// Evidence that the CPU executes the ARMv8.2 SHA-512 instructions. Only
/// [`Sha3::detect`] creates one, after a successful runtime check. Rust's
/// AArch64 target feature `sha3` (and the `is_aarch64_feature_detected!("sha3")`
/// name) stands for FEAT_SHA512 and FEAT_SHA3 together ("Enable SHA512 and
/// SHA3 support"), and the SHA-512 intrinsics require exactly it, so the token
/// is named after it, as [`Sha2`] covers SHA-1. `sha512_aarch64` uses it; the
/// Keccak family has no back end, because a lane-per-vector permutation with
/// the SHA-3 instructions measured no faster than the portable code.
#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224"
    )
))]
#[derive(Clone, Copy)]
pub(crate) struct Sha3(());

#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224"
    )
))]
impl Sha3 {
    /// `Some` when the running CPU has the ARMv8.2 SHA-512 (and SHA-3)
    /// instructions.
    pub(crate) fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("sha3").then_some(Self(()))
    }
}

/// Evidence that the CPU executes the ARMv8 Cryptographic Extension AES and
/// 64-bit carry-less multiply (`PMULL`) instructions. Only [`Aes::detect`]
/// creates one, after a successful runtime check. Rust's AArch64 target
/// feature `aes` stands for FEAT_AES and FEAT_PMULL together, and `vmull_p64`
/// requires exactly it, so the token is named after it. Detection checks
/// both names: on Linux and Android the `"aes"` detection name alone reports
/// only the AES instructions, and a CPU or virtual machine may have those
/// without PMULL. `crc_pmull_aarch64` uses it for CRC-64/NVME, CRC-64/XZ,
/// CRC-32 and CRC-32C.
#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "crc32",
        feature = "crc32c"
    )
))]
#[derive(Clone, Copy)]
pub(crate) struct Aes(());

#[cfg(all(
    target_arch = "aarch64",
    any(
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "crc32",
        feature = "crc32c"
    )
))]
impl Aes {
    /// `Some` when the running CPU has the ARMv8 AES and PMULL instructions.
    pub(crate) fn detect() -> Option<Self> {
        (std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull"))
        .then_some(Self(()))
    }
}

/// Evidence that the CPU executes the Advanced SIMD (NEON) instructions. Only
/// [`Neon::detect`] creates one, after a successful runtime check. NEON
/// (FEAT_AdvSIMD) is part of the AArch64 baseline, but an intrinsic still
/// needs a function that enables Rust's `neon` target feature, and calling
/// such a function from ordinary code is `unsafe`, so the call is justified
/// the same way as the other back ends. `blake3_aarch64` and `xxh3_aarch64`
/// use it.
#[cfg(all(
    target_arch = "aarch64",
    any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128")
))]
#[derive(Clone, Copy)]
pub(crate) struct Neon(());

#[cfg(all(
    target_arch = "aarch64",
    any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128")
))]
impl Neon {
    /// `Some` when the running CPU has the Advanced SIMD instructions.
    pub(crate) fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("neon").then_some(Self(()))
    }
}

/// Evidence that the CPU executes the x86 carry-less multiply instruction
/// `PCLMULQDQ` and SSE2. Only [`Pclmulqdq::detect`] creates one, after a
/// successful runtime check. Rust's x86 target feature `pclmulqdq` names
/// exactly the CPUID bit of `PCLMULQDQ`, which `_mm_clmulepi64_si128`
/// requires; the folding loop's other instructions (`PXOR`, `MOVQ`,
/// `PUNPCKHQDQ`) are SSE2, part of the x86-64 baseline, which detection
/// checks too so that every feature the `#[target_feature]` functions enable
/// is proven. `crc_clmul_x86_64` uses it for CRC-64/NVME, CRC-64/XZ and
/// CRC-32.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "crc64-nvme", feature = "crc64-xz", feature = "crc32")
))]
#[derive(Clone, Copy)]
pub(crate) struct Pclmulqdq(());

#[cfg(all(
    target_arch = "x86_64",
    any(feature = "crc64-nvme", feature = "crc64-xz", feature = "crc32")
))]
impl Pclmulqdq {
    /// `Some` when the running CPU has the PCLMULQDQ and SSE2 instructions.
    pub(crate) fn detect() -> Option<Self> {
        (std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse2"))
        .then_some(Self(()))
    }
}

/// Evidence that the CPU executes the SSE4.2 instructions, among them the
/// CRC-32C instruction `CRC32`. Only [`Sse42::detect`] creates one, after a
/// successful runtime check. Rust's x86 target feature `sse4.2` names the
/// CPUID bit of `CRC32`, which `_mm_crc32_u64` and `_mm_crc32_u8` require,
/// and the back end executes no other vector instruction; but enabling it in
/// a `#[target_feature]` function also enables the features it implies in
/// rustc's table, `sse4.1`, `ssse3`, `sse3` and `sse2`, so detection checks
/// all five, as [`Pclmulqdq::detect`] checks `sse2`. `crc32c_x86_64` uses it
/// for CRC-32C.
#[cfg(all(target_arch = "x86_64", feature = "crc32c"))]
#[derive(Clone, Copy)]
pub(crate) struct Sse42(());

#[cfg(all(target_arch = "x86_64", feature = "crc32c"))]
impl Sse42 {
    /// `Some` when the running CPU has SSE4.2 and the features rustc's
    /// `sse4.2` implies: SSE4.1, SSSE3, SSE3 and SSE2.
    pub(crate) fn detect() -> Option<Self> {
        (std::arch::is_x86_feature_detected!("sse4.2")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse3")
            && std::arch::is_x86_feature_detected!("sse2"))
        .then_some(Self(()))
    }
}

/// Evidence that the CPU executes the SSE2 instructions. Only
/// [`Sse2::detect`] creates one, after a successful runtime check. SSE2 is
/// part of the x86-64 baseline, but the intrinsics still need a function
/// that enables Rust's `sse2` target feature (which implies no other
/// feature), and calling such a function from ordinary code is `unsafe`, so
/// the call is justified the same way as the other back ends.
/// `blake3_x86_64` uses it for BLAKE3, and `xxh3_x86_64` for XXH3-64 and
/// XXH3-128.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128")
))]
#[derive(Clone, Copy)]
pub(crate) struct Sse2(());

#[cfg(all(
    target_arch = "x86_64",
    any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128")
))]
impl Sse2 {
    /// `Some` when the running CPU has the SSE2 instructions.
    pub(crate) fn detect() -> Option<Self> {
        std::arch::is_x86_feature_detected!("sse2").then_some(Self(()))
    }
}

#[cfg(all(
    test,
    target_arch = "aarch64",
    any(
        feature = "sha1",
        feature = "sha256",
        feature = "sha224",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "crc32",
        feature = "crc32c",
        feature = "blake3",
        feature = "xxh3-64",
        feature = "xxh3-128"
    )
))]
mod tests {
    /// The `Sha2` token exists exactly when the `sha2` detection name holds,
    /// and on Apple silicon, which has the SHA-1 and SHA-256 instructions, it
    /// holds, so the check is not vacuous there.
    #[cfg(any(feature = "sha1", feature = "sha256", feature = "sha224"))]
    #[test]
    fn sha2_detect_requires_sha2() {
        let sha2 = std::arch::is_aarch64_feature_detected!("sha2");
        if cfg!(target_os = "macos") {
            assert!(sha2, "Apple silicon has the SHA-1 and SHA-256 instructions");
        }
        assert_eq!(super::Sha2::detect().is_some(), sha2);
    }

    /// The `Sha3` token exists exactly when the `sha3` detection name holds,
    /// and on Apple silicon, which has the SHA-512 and SHA-3 instructions, it
    /// holds, so the check is not vacuous there.
    #[cfg(any(
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224"
    ))]
    #[test]
    fn sha3_detect_requires_sha3() {
        let sha3 = std::arch::is_aarch64_feature_detected!("sha3");
        if cfg!(target_os = "macos") {
            assert!(sha3, "Apple silicon has the SHA-512 and SHA-3 instructions");
        }
        assert_eq!(super::Sha3::detect().is_some(), sha3);
    }

    /// The `Aes` token exists exactly when both detection names hold, and on
    /// Apple silicon, which has AES and PMULL, both hold, so the check is
    /// not vacuous there.
    #[cfg(any(
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "crc32",
        feature = "crc32c"
    ))]
    #[test]
    fn aes_detect_requires_aes_and_pmull() {
        let aes = std::arch::is_aarch64_feature_detected!("aes");
        let pmull = std::arch::is_aarch64_feature_detected!("pmull");
        if cfg!(target_os = "macos") {
            assert!(
                aes && pmull,
                "Apple silicon has the AES and PMULL instructions"
            );
        }
        assert_eq!(super::Aes::detect().is_some(), aes && pmull);
    }

    /// The `Neon` token exists exactly when the `neon` detection name holds,
    /// which on AArch64 is always, so the BLAKE3 and XXH3 back ends are
    /// always usable there.
    #[cfg(any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128"))]
    #[test]
    fn neon_detect_requires_neon() {
        let neon = std::arch::is_aarch64_feature_detected!("neon");
        assert!(neon, "NEON is part of the AArch64 baseline");
        assert_eq!(super::Neon::detect().is_some(), neon);
    }
}

#[cfg(all(
    test,
    target_arch = "x86_64",
    any(
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "crc32",
        feature = "crc32c",
        feature = "blake3",
        feature = "xxh3-64",
        feature = "xxh3-128"
    )
))]
mod tests_x86_64 {
    /// The `Pclmulqdq` token exists exactly when both detection names hold.
    #[cfg(any(feature = "crc64-nvme", feature = "crc64-xz", feature = "crc32"))]
    #[test]
    fn pclmulqdq_detect_requires_pclmulqdq_and_sse2() {
        let pclmulqdq = std::arch::is_x86_feature_detected!("pclmulqdq");
        let sse2 = std::arch::is_x86_feature_detected!("sse2");
        assert!(sse2, "SSE2 is part of the x86-64 baseline");
        assert_eq!(super::Pclmulqdq::detect().is_some(), pclmulqdq && sse2);
    }

    /// The `Sse42` token exists exactly when SSE4.2 and every feature
    /// rustc's `sse4.2` implies are detected.
    #[cfg(feature = "crc32c")]
    #[test]
    fn sse42_detect_requires_sse4_2_and_its_implied_features() {
        let all = std::arch::is_x86_feature_detected!("sse4.2")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse3")
            && std::arch::is_x86_feature_detected!("sse2");
        assert_eq!(super::Sse42::detect().is_some(), all);
    }

    /// The `Sse2` token exists exactly when SSE2 is detected, which on
    /// x86-64 is always, so the BLAKE3 and XXH3 back ends are always usable
    /// there.
    #[cfg(any(feature = "blake3", feature = "xxh3-64", feature = "xxh3-128"))]
    #[test]
    fn sse2_detect_requires_sse2() {
        let sse2 = std::arch::is_x86_feature_detected!("sse2");
        assert!(sse2, "SSE2 is part of the x86-64 baseline");
        assert_eq!(super::Sse2::detect().is_some(), sse2);
    }
}
