//! The accelerated back ends against the portable code.
//!
//! `simd_accelerated_*` checks which algorithms report a usable back end, in
//! every build: with the `simd` feature, on AArch64, SHA-256, SHA-224 and
//! SHA-1 on a CPU with the SHA-2 instructions, CRC-32 and CRC-32C on one with
//! the CRC32 instructions or the PMULL carry-less multiply, SHA-512, SHA-384, SHA-512/256 and SHA-512/224 on
//! one with the ARMv8.2 SHA-512 instructions (Rust's `sha3` feature),
//! CRC-64/NVME and CRC-64/XZ on one with the PMULL carry-less multiply
//! (Rust's `aes` feature), BLAKE3, XXH3-64 and XXH3-128 on one with NEON;
//! on x86-64, CRC-32, CRC-64/NVME and CRC-64/XZ on a CPU with PCLMULQDQ (and
//! SSE2), CRC-32C on one with SSE4.2 (and SSE4.1, SSSE3, SSE3 and SSE2), and
//! BLAKE3, XXH3-64 and XXH3-128 with SSE2, which every x86-64 CPU has;
//! and nothing else; without it, nothing.
//! The differential tests, compiled with `simd`, hash many lengths and update
//! patterns through `Execution::simd` and through the default execution and
//! require identical digests. Where no back end is usable (another CPU or
//! architecture) both sides run the portable code and the tests still pass.

use hasher::{Algorithm, simd_compiled};

/// Whether this CPU and build should have a back end for `name`.
fn back_end_expected(name: &str) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let sha2 = std::arch::is_aarch64_feature_detected!("sha2");
        let crc = std::arch::is_aarch64_feature_detected!("crc");
        let sha3 = std::arch::is_aarch64_feature_detected!("sha3");
        let aes = std::arch::is_aarch64_feature_detected!("aes");
        // The `Aes` token needs both: on Linux `aes` alone does not imply
        // the PMULL instructions.
        let pmull = std::arch::is_aarch64_feature_detected!("pmull");
        let neon = std::arch::is_aarch64_feature_detected!("neon");
        if cfg!(target_os = "macos") {
            // Every Apple-silicon CPU has all six, so the expectation below
            // is not vacuous there.
            assert!(sha2 && crc && sha3 && aes && pmull && neon);
        }
        simd_compiled()
            && match name {
                "sha256" | "sha224" | "sha1" => sha2,
                // The CRC32 instructions, the PMULL folding, or both.
                "crc32" | "crc32c" => crc || (aes && pmull),
                "sha512" | "sha384" | "sha512-256" | "sha512-224" => sha3,
                "crc64-nvme" | "crc64-xz" => aes && pmull,
                "blake3" | "xxh3-64" | "xxh3-128" => neon,
                _ => false,
            }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let pclmulqdq = std::arch::is_x86_feature_detected!("pclmulqdq");
        // The `Pclmulqdq` token also checks SSE2, part of the x86-64 baseline.
        let sse2 = std::arch::is_x86_feature_detected!("sse2");
        // The `Sse42` token checks SSE4.2 and the features rustc's `sse4.2`
        // implies.
        let sse42 = std::arch::is_x86_feature_detected!("sse4.2")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse3")
            && sse2;
        simd_compiled()
            && match name {
                "crc32c" => sse42,
                "crc32" | "crc64-nvme" | "crc64-xz" => pclmulqdq && sse2,
                // The `Sse2` token checks SSE2 alone.
                "blake3" | "xxh3-64" | "xxh3-128" => sse2,
                _ => false,
            }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = name;
        false
    }
}

#[test]
fn simd_accelerated_is_exactly_the_back_ends_the_cpu_supports() {
    assert_eq!(simd_compiled(), cfg!(feature = "simd"));
    for &algorithm in Algorithm::all() {
        let accelerated = back_end_expected(algorithm.name());
        assert_eq!(algorithm.accelerated(), accelerated, "{}", algorithm.name());
        if !simd_compiled() {
            assert!(!algorithm.accelerated(), "{}", algorithm.name());
        }
    }
}

#[cfg(all(
    feature = "simd",
    any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "blake3",
        feature = "xxh3-64",
        feature = "xxh3-128"
    )
))]
mod differential {
    #[allow(unused_imports)]
    use hasher::{Algorithm, Digest, Execution, Hasher, Params};

    /// Deterministic pseudo-random bytes (xorshift64*), so the inputs are not
    /// the periodic pattern the vector sets use.
    fn random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect()
    }

    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "blake3"
    ))]
    fn hasher(algorithm: Algorithm, simd: bool) -> Hasher {
        Hasher::with_execution(algorithm, &Params::new(), &Execution::new().simd(simd)).unwrap()
    }

    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "blake3"
    ))]
    fn one_update(algorithm: Algorithm, simd: bool, message: &[u8]) -> Digest {
        let mut state = hasher(algorithm, simd);
        state.update(message).unwrap();
        state.finalize()
    }

    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "blake3"
    ))]
    fn pieces(algorithm: Algorithm, simd: bool, message: &[u8], size: usize) -> Digest {
        let mut state = hasher(algorithm, simd);
        for piece in message.chunks(size) {
            state.update(piece).unwrap();
        }
        state.finalize()
    }

    /// Every length 0..=300, and 63, 64 and 65 bytes around each multiple of
    /// 64 up to 8 KiB, which includes both sides of every multiple of the
    /// 128-byte SHA-512 block; for SHA-512, SHA-384, SHA-512/256 and
    /// SHA-512/224 also 111, 112 and 113 bytes past each multiple of 128, where the length field
    /// stops fitting in the last block; for CRC-32 and CRC-32C, which take eight bytes per
    /// instruction, also both sides of every multiple of 8 up to 4 KiB; for
    /// CRC-64/NVME, CRC-64/XZ, CRC-32 and CRC-32C, which fold 16-byte blocks
    /// in 128-byte strides (the 32-bit CRCs from 128 bytes, `FOLD_MIN`, with
    /// the CRC32 instructions), both sides of every multiple of 16 up to
    /// 8 KiB.
    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz"
    ))]
    fn lengths(algorithm: Algorithm) -> Vec<usize> {
        let mut lengths = (0..=300).collect::<Vec<_>>();
        for blocks in 5..=128 {
            lengths.extend([64 * blocks - 1, 64 * blocks, 64 * blocks + 1]);
        }
        if ["sha512", "sha384", "sha512-256", "sha512-224"].contains(&algorithm.name()) {
            for blocks in 0..64 {
                lengths.extend([128 * blocks + 111, 128 * blocks + 112, 128 * blocks + 113]);
            }
        }
        if ["crc32", "crc32c"].contains(&algorithm.name()) {
            for words in 38..=512 {
                lengths.extend([8 * words - 1, 8 * words, 8 * words + 1]);
            }
        }
        if ["crc64-nvme", "crc64-xz", "crc32", "crc32c"].contains(&algorithm.name()) {
            for blocks in 19..=512 {
                lengths.extend([16 * blocks - 1, 16 * blocks, 16 * blocks + 1]);
            }
        }
        lengths.sort_unstable();
        lengths.dedup();
        lengths
    }

    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz"
    ))]
    fn check(algorithm: Algorithm) {
        let name = algorithm.name();
        let longest = 64 * 128 + 1;
        for seed in [1, 0x9e37_79b9_7f4a_7c15] {
            let input = random_bytes(longest, seed);
            for len in lengths(algorithm) {
                let message = &input[..len];
                let context = format!("{name}, seed {seed:#x}, length {len}");
                let expected = one_update(algorithm, false, message);
                assert_eq!(
                    one_update(algorithm, true, message),
                    expected,
                    "{context}, one update"
                );
                assert_eq!(
                    pieces(algorithm, true, message, 1),
                    expected,
                    "{context}, one-byte updates"
                );
                for size in [7, 63, 64, 65, 127, 128, 129, 200] {
                    assert_eq!(
                        pieces(algorithm, true, message, size),
                        expected,
                        "{context}, {size}-byte updates"
                    );
                }
                for split in [
                    1,
                    55,
                    56,
                    63,
                    64,
                    65,
                    111,
                    112,
                    127,
                    128,
                    129,
                    len / 2,
                    len.saturating_sub(1),
                ] {
                    let split = split.min(len);
                    let mut state = hasher(algorithm, true);
                    state.update(&message[..split]).unwrap();
                    state.update(&message[split..]).unwrap();
                    assert_eq!(state.finalize(), expected, "{context}, split at {split}");
                }
                let digest = hasher(algorithm, true).digest_reader(message).unwrap();
                assert_eq!(digest, expected, "{context}, digest_reader");
            }
        }
    }

    /// One update of many blocks, which the back end compresses in one call,
    /// and the reader path across its stack and heap buffers.
    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz",
        feature = "blake3"
    ))]
    fn check_multi_block(algorithm: Algorithm) {
        let name = algorithm.name();
        let input = random_bytes(3 * 1024 * 1024 + 17, 7);
        let expected = one_update(algorithm, false, &input);
        assert_eq!(
            one_update(algorithm, true, &input),
            expected,
            "{name}, one update"
        );
        for size in [4096 + 7, 65_536, 1 << 20] {
            assert_eq!(
                pieces(algorithm, true, &input, size),
                expected,
                "{name}, {size}-byte updates"
            );
        }
        let digest = hasher(algorithm, true).digest_reader(&input[..]).unwrap();
        assert_eq!(digest, expected, "{name}, digest_reader");
        // The CRCs split this input across threads (the 1 MiB threshold and
        // 256 KiB segments), each worker with the back end; the SHA family
        // reads it sequentially.
        for threads in [2, 3, 4, 9] {
            let digest = hasher(algorithm, true)
                .digest_reader_parallel(&input[..], threads)
                .unwrap();
            assert_eq!(
                digest, expected,
                "{name}, digest_reader_parallel, {threads} threads"
            );
        }
    }

    /// A deterministic generator (xorshift64*) for lengths and split points.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// Uniform enough in `0..=max` for test inputs.
        fn up_to(&mut self, max: usize) -> usize {
            (self.next() % (max as u64 + 1)) as usize
        }
    }

    /// The longest random-split input, 300 KiB.
    const RANDOM_LONGEST: usize = 300 * 1024;

    /// The typical update sizes of the random splits: tens of bytes, about
    /// 1.5 KiB, about 5 KiB and about 70 KiB. Each piece is drawn from 0 to
    /// twice the scale, so empty updates occur too.
    const RANDOM_SCALES: [usize; 4] = [24, 1536, 5120, 70 * 1024];

    /// `cases` random messages of up to 300 KiB, a quarter of any length, a
    /// quarter within 3 bytes of a multiple of 1,024, a quarter within 3
    /// bytes of a multiple of 4,096 and a quarter of at most 6,000 bytes,
    /// each fed to the back end in random pieces at one of the scales (the
    /// scale cycles every four cases, so every length class meets every
    /// scale; or,
    /// every fifth case, with each piece at a random scale) and compared with
    /// the portable code in one update. `params[case % params.len()]` is the
    /// parameter set of each case.
    fn check_random_splits(algorithm: Algorithm, params: &[Params], cases: usize) {
        let name = algorithm.name();
        let input = random_bytes(RANDOM_LONGEST, 0x5eed_0000 ^ cases as u64);
        let mut rng = Rng(0x0123_4567_89ab_cdef ^ cases as u64);
        let near = |rng: &mut Rng, unit: usize| {
            let multiple = unit * rng.up_to(RANDOM_LONGEST / unit);
            (multiple + rng.up_to(6))
                .saturating_sub(3)
                .min(RANDOM_LONGEST)
        };
        for case in 0..cases {
            let len = match case % 4 {
                0 => rng.up_to(RANDOM_LONGEST),
                1 => near(&mut rng, 1024),
                2 => near(&mut rng, 4096),
                _ => rng.up_to(6000),
            };
            let message = &input[..len];
            let params = &params[case % params.len()];
            let mixed = case % 5 == 4;
            let scale = RANDOM_SCALES[case / 4 % RANDOM_SCALES.len()];
            let context = format!(
                "{name}, case {case}, length {len}, {params:?}, {}",
                if mixed {
                    "mixed scales".to_string()
                } else {
                    format!("scale {scale}")
                }
            );
            let mut portable = Hasher::with_params(algorithm, params).unwrap();
            portable.update(message).unwrap();
            let expected = portable.finalize();
            let mut state =
                Hasher::with_execution(algorithm, params, &Execution::new().simd(true)).unwrap();
            let mut rest = message;
            while !rest.is_empty() {
                let scale = if mixed {
                    RANDOM_SCALES[rng.up_to(RANDOM_SCALES.len() - 1)]
                } else {
                    scale
                };
                let (piece, tail) = rest.split_at(rng.up_to(2 * scale).min(rest.len()));
                state.update(piece).unwrap();
                rest = tail;
            }
            assert_eq!(state.finalize(), expected, "{context}");
        }
    }

    /// Random splits for an algorithm without parameters.
    #[cfg(any(
        feature = "sha256",
        feature = "sha224",
        feature = "sha1",
        feature = "crc32",
        feature = "crc32c",
        feature = "sha512",
        feature = "sha384",
        feature = "sha512-256",
        feature = "sha512-224",
        feature = "crc64-nvme",
        feature = "crc64-xz"
    ))]
    fn check_random(algorithm: Algorithm) {
        check_random_splits(algorithm, &[Params::new()], 120);
    }

    #[cfg(feature = "sha256")]
    #[test]
    fn sha256_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha256);
    }

    #[cfg(feature = "sha224")]
    #[test]
    fn sha224_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha224);
    }

    #[cfg(feature = "sha1")]
    #[test]
    fn sha1_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha1);
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Crc32);
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Crc32c);
    }

    #[cfg(feature = "sha512")]
    #[test]
    fn sha512_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha512);
    }

    #[cfg(feature = "sha384")]
    #[test]
    fn sha384_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha384);
    }

    #[cfg(feature = "sha512-256")]
    #[test]
    fn sha512_256_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha512_256);
    }

    #[cfg(feature = "sha512-224")]
    #[test]
    fn sha512_224_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Sha512_224);
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Crc64Nvme);
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_simd_matches_portable_for_random_splits() {
        check_random(Algorithm::Crc64Xz);
    }

    #[cfg(feature = "blake3")]
    #[test]
    fn blake3_simd_matches_portable_for_random_splits() {
        check_random_splits(Algorithm::Blake3, &[Params::new()], 300);
    }

    /// The XXH3 seed variants: unset (the default secret), 0 (also the
    /// default secret) and a non-zero seed (a derived secret).
    #[cfg(any(feature = "xxh3-64", feature = "xxh3-128"))]
    fn xxh3_seed_params() -> [Params; 3] {
        [
            Params::new(),
            Params::new().seed(0),
            Params::new().seed(0x9e37_79b9_7f4a_7c15),
        ]
    }

    #[cfg(feature = "xxh3-64")]
    #[test]
    fn xxh3_64_simd_matches_portable_for_random_splits() {
        check_random_splits(Algorithm::Xxh3_64, &xxh3_seed_params(), 300);
    }

    #[cfg(feature = "xxh3-128")]
    #[test]
    fn xxh3_128_simd_matches_portable_for_random_splits() {
        check_random_splits(Algorithm::Xxh3_128, &xxh3_seed_params(), 300);
    }

    #[cfg(feature = "sha256")]
    #[test]
    fn sha256_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha256);
    }

    #[cfg(feature = "sha256")]
    #[test]
    fn sha256_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha256);
    }

    #[cfg(feature = "sha224")]
    #[test]
    fn sha224_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha224);
    }

    #[cfg(feature = "sha224")]
    #[test]
    fn sha224_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha224);
    }

    #[cfg(feature = "sha1")]
    #[test]
    fn sha1_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha1);
    }

    #[cfg(feature = "sha1")]
    #[test]
    fn sha1_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha1);
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Crc32);
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Crc32);
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Crc32c);
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Crc32c);
    }

    #[cfg(feature = "sha512")]
    #[test]
    fn sha512_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha512);
    }

    #[cfg(feature = "sha512")]
    #[test]
    fn sha512_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha512);
    }

    #[cfg(feature = "sha384")]
    #[test]
    fn sha384_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha384);
    }

    #[cfg(feature = "sha384")]
    #[test]
    fn sha384_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha384);
    }

    #[cfg(feature = "sha512-256")]
    #[test]
    fn sha512_256_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha512_256);
    }

    #[cfg(feature = "sha512-256")]
    #[test]
    fn sha512_256_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha512_256);
    }

    #[cfg(feature = "sha512-224")]
    #[test]
    fn sha512_224_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Sha512_224);
    }

    #[cfg(feature = "sha512-224")]
    #[test]
    fn sha512_224_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Sha512_224);
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Crc64Nvme);
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Crc64Nvme);
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_simd_matches_portable_for_every_length_and_split() {
        check(Algorithm::Crc64Xz);
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Crc64Xz);
    }

    /// Messages that start at every offset 0 to 15 of the buffer, so the
    /// blocks the CRC back ends read (eight bytes for CRC-32 and CRC-32C, 16
    /// for the CRC-64 folding) start at every alignment, in one update and
    /// in two, where the register the first update leaves is carried into a
    /// second that starts at an odd offset; for lengths 0 to 300 and both
    /// sides of every multiple of 16 up to 1,040 bytes.
    #[cfg(any(
        feature = "crc32",
        feature = "crc32c",
        feature = "crc64-nvme",
        feature = "crc64-xz"
    ))]
    fn check_offsets(algorithm: Algorithm) {
        let name = algorithm.name();
        let input = random_bytes(1100, 0x000f_f5e7);
        let mut lengths = (0..=300).collect::<Vec<_>>();
        for blocks in 19..=65 {
            lengths.extend([16 * blocks - 1, 16 * blocks, 16 * blocks + 1]);
        }
        for start in 0..16 {
            for &len in &lengths {
                let message = &input[start..start + len];
                let context = format!("{name}, start {start}, length {len}");
                let expected = one_update(algorithm, false, message);
                assert_eq!(
                    one_update(algorithm, true, message),
                    expected,
                    "{context}, one update"
                );
                for split in [1, 3, 9, 17, (len / 2) | 1] {
                    let split = split.min(len);
                    let mut state = hasher(algorithm, true);
                    state.update(&message[..split]).unwrap();
                    state.update(&message[split..]).unwrap();
                    assert_eq!(state.finalize(), expected, "{context}, split at {split}");
                }
            }
        }
    }

    #[cfg(feature = "crc32")]
    #[test]
    fn crc32_simd_matches_portable_at_every_start_offset() {
        check_offsets(Algorithm::Crc32);
    }

    #[cfg(feature = "crc32c")]
    #[test]
    fn crc32c_simd_matches_portable_at_every_start_offset() {
        check_offsets(Algorithm::Crc32c);
    }

    #[cfg(feature = "crc64-nvme")]
    #[test]
    fn crc64_nvme_simd_matches_portable_at_every_start_offset() {
        check_offsets(Algorithm::Crc64Nvme);
    }

    #[cfg(feature = "crc64-xz")]
    #[test]
    fn crc64_xz_simd_matches_portable_at_every_start_offset() {
        check_offsets(Algorithm::Crc64Xz);
    }

    /// BLAKE3 lengths: every length 0..=300; both sides of every multiple
    /// of 64 up to 8 KiB; every length from 3,000 to 6,200 in steps of 7
    /// together with both sides of each chunk boundary in that range; and
    /// both sides of 1 to 20 chunks and of 32, 64 and 65 chunks, which covers
    /// the four-chunk groups of the back end and the portable remainder.
    #[cfg(feature = "blake3")]
    fn blake3_lengths() -> Vec<usize> {
        let mut lengths = (0..=300).collect::<Vec<_>>();
        for blocks in 5..=128 {
            lengths.extend([64 * blocks - 1, 64 * blocks, 64 * blocks + 1]);
        }
        lengths.extend((3000..=6200).step_by(7));
        for chunks in (1..=20).chain([32, 64, 65]) {
            lengths.extend([1024 * chunks - 1, 1024 * chunks, 1024 * chunks + 1]);
        }
        lengths.sort_unstable();
        lengths.dedup();
        lengths
    }

    #[cfg(feature = "blake3")]
    #[test]
    fn blake3_simd_matches_portable_for_every_length_and_split() {
        let algorithm = Algorithm::Blake3;
        let lengths = blake3_lengths();
        let longest = *lengths.last().unwrap();
        for seed in [1, 0x9e37_79b9_7f4a_7c15] {
            let input = random_bytes(longest, seed);
            for &len in &lengths {
                let message = &input[..len];
                let context = format!("blake3, seed {seed:#x}, length {len}");
                let expected = one_update(algorithm, false, message);
                assert_eq!(
                    one_update(algorithm, true, message),
                    expected,
                    "{context}, one update"
                );
                if len <= 8193 {
                    assert_eq!(
                        pieces(algorithm, true, message, 1),
                        expected,
                        "{context}, one-byte updates"
                    );
                }
                for size in [7, 64, 1000, 1024, 1025, 4095, 4096, 4097, 5000, 8192] {
                    assert_eq!(
                        pieces(algorithm, true, message, size),
                        expected,
                        "{context}, {size}-byte updates"
                    );
                }
                for split in [
                    1,
                    63,
                    1023,
                    1024,
                    1025,
                    4096,
                    4097,
                    len / 2,
                    len - len.min(1),
                ] {
                    let split = split.min(len);
                    let mut state = hasher(algorithm, true);
                    state.update(&message[..split]).unwrap();
                    state.update(&message[split..]).unwrap();
                    assert_eq!(state.finalize(), expected, "{context}, split at {split}");
                }
                let digest = hasher(algorithm, true).digest_reader(message).unwrap();
                assert_eq!(digest, expected, "{context}, digest_reader");
            }
        }
    }

    /// About 3 MiB + 17 bytes, which `digest_reader_parallel` splits into
    /// subtrees for the workers.
    #[cfg(feature = "blake3")]
    #[test]
    fn blake3_simd_matches_portable_on_multi_block_inputs() {
        check_multi_block(Algorithm::Blake3);
    }

    /// About 1 MiB and 3 MiB + 1 byte, in one update and through the
    /// parallel reader with the back end on the workers.
    #[cfg(feature = "blake3")]
    #[test]
    fn blake3_simd_matches_portable_around_one_and_three_mebibytes() {
        let input = random_bytes(3 * 1024 * 1024 + 1, 11);
        for len in [(1 << 20) - 1, 1 << 20, (1 << 20) + 1, input.len()] {
            let message = &input[..len];
            let expected = one_update(Algorithm::Blake3, false, message);
            assert_eq!(
                one_update(Algorithm::Blake3, true, message),
                expected,
                "{len}"
            );
            for threads in [2, 3, 4, 9] {
                let digest = hasher(Algorithm::Blake3, true)
                    .digest_reader_parallel(message, threads)
                    .unwrap();
                assert_eq!(digest, expected, "{len}, {threads} threads");
            }
        }
    }

    /// XXH3 lengths: every length 0..=300, which crosses the 240-byte limit
    /// of the medium-input algorithm (the back end only sees longer inputs);
    /// both sides of every multiple of 64 up to 8 KiB, the stripe; both
    /// sides of 1 to 12 and of 32 and 33 blocks of 1024 bytes, where the
    /// scramble runs; and lengths 1,000 to 3,200 in steps of 13, which cross
    /// the back end's 1,024-byte minimum call at every stripe position.
    #[cfg(any(feature = "xxh3-64", feature = "xxh3-128"))]
    fn xxh3_lengths() -> Vec<usize> {
        let mut lengths = (0..=300).collect::<Vec<_>>();
        for stripes in 5..=128 {
            lengths.extend([64 * stripes - 1, 64 * stripes, 64 * stripes + 1]);
        }
        for blocks in (1..=12).chain([32, 33]) {
            lengths.extend([1024 * blocks - 1, 1024 * blocks, 1024 * blocks + 1]);
        }
        lengths.extend((1000..=3200).step_by(13));
        lengths.sort_unstable();
        lengths.dedup();
        lengths
    }

    #[cfg(any(feature = "xxh3-64", feature = "xxh3-128"))]
    fn seeded(algorithm: Algorithm, seed: u64, simd: bool) -> Hasher {
        Hasher::with_execution(
            algorithm,
            &Params::new().seed(seed),
            &Execution::new().simd(simd),
        )
        .unwrap()
    }

    /// Every XXH3 length in one update, byte at a time (up to 4 KiB + 1),
    /// in pieces of several sizes, split in two, and through
    /// `digest_reader`, with seed 0 (the default secret) and two others
    /// (derived secrets), against the portable code in one update.
    #[cfg(any(feature = "xxh3-64", feature = "xxh3-128"))]
    fn check_xxh3(algorithm: Algorithm) {
        let lengths = xxh3_lengths();
        let input = random_bytes(*lengths.last().unwrap(), 5);
        for seed in [0, 1, 0x9e37_79b9_7f4a_7c15] {
            for &len in &lengths {
                let message = &input[..len];
                let context = format!("{}, seed {seed:#x}, length {len}", algorithm.name());
                let mut portable = seeded(algorithm, seed, false);
                portable.update(message).unwrap();
                let expected = portable.finalize();
                let mut state = seeded(algorithm, seed, true);
                state.update(message).unwrap();
                assert_eq!(state.finalize(), expected, "{context}, one update");
                let mut sizes = vec![7, 64, 255, 256, 257, 1000, 1024, 1025, 4096, 5000];
                if len <= 4097 {
                    sizes.push(1);
                }
                for size in sizes {
                    let mut state = seeded(algorithm, seed, true);
                    for piece in message.chunks(size) {
                        state.update(piece).unwrap();
                    }
                    assert_eq!(state.finalize(), expected, "{context}, {size}-byte updates");
                }
                for split in [1, 63, 64, 241, 1023, 1024, 1025, 2047, len / 2] {
                    let split = split.min(len);
                    let mut state = seeded(algorithm, seed, true);
                    state.update(&message[..split]).unwrap();
                    state.update(&message[split..]).unwrap();
                    assert_eq!(state.finalize(), expected, "{context}, split at {split}");
                }
                let digest = seeded(algorithm, seed, true)
                    .digest_reader(message)
                    .unwrap();
                assert_eq!(digest, expected, "{context}, digest_reader");
            }
        }
    }

    /// About 1 MiB, in one update, in 64 KiB pieces and through
    /// `digest_reader`, with seed 0 and a non-zero seed.
    #[cfg(any(feature = "xxh3-64", feature = "xxh3-128"))]
    fn check_xxh3_mebibyte(algorithm: Algorithm) {
        let input = random_bytes((1 << 20) + 1, 13);
        for seed in [0, 0x0123_4567_89ab_cdef] {
            for len in [(1 << 20) - 1, 1 << 20, (1 << 20) + 1] {
                let message = &input[..len];
                let context = format!("{}, seed {seed:#x}, length {len}", algorithm.name());
                let mut portable = seeded(algorithm, seed, false);
                portable.update(message).unwrap();
                let expected = portable.finalize();
                let mut state = seeded(algorithm, seed, true);
                state.update(message).unwrap();
                assert_eq!(state.finalize(), expected, "{context}, one update");
                let mut state = seeded(algorithm, seed, true);
                for piece in message.chunks(65_536) {
                    state.update(piece).unwrap();
                }
                assert_eq!(state.finalize(), expected, "{context}, 64 KiB updates");
                let digest = seeded(algorithm, seed, true)
                    .digest_reader(message)
                    .unwrap();
                assert_eq!(digest, expected, "{context}, digest_reader");
            }
        }
    }

    #[cfg(feature = "xxh3-64")]
    #[test]
    fn xxh3_64_simd_matches_portable_for_every_length_and_split() {
        check_xxh3(Algorithm::Xxh3_64);
    }

    #[cfg(feature = "xxh3-64")]
    #[test]
    fn xxh3_64_simd_matches_portable_around_one_mebibyte() {
        check_xxh3_mebibyte(Algorithm::Xxh3_64);
    }

    #[cfg(feature = "xxh3-128")]
    #[test]
    fn xxh3_128_simd_matches_portable_for_every_length_and_split() {
        check_xxh3(Algorithm::Xxh3_128);
    }

    #[cfg(feature = "xxh3-128")]
    #[test]
    fn xxh3_128_simd_matches_portable_around_one_mebibyte() {
        check_xxh3_mebibyte(Algorithm::Xxh3_128);
    }
}
