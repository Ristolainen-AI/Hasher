//! The SHA-512 compression function (NIST FIPS 180-4 section 6.4.2) with the
//! ARMv8.2 SHA-512 instructions (FEAT_SHA512), for SHA-512, SHA-384,
//! SHA-512/256 and SHA-512/224.
//!
//! The instructions work on two 64-bit lanes, lane 0 first. The working
//! variables are held in pairs `ab = [a, b]`, `cd = [c, d]`, `ef = [e, f]` and
//! `gh = [g, h]`, and the round words in pairs `wk = [W[t] + K[t],
//! W[t+1] + K[t+1]]`:
//!
//! - `SHA512H` (`vsha512hq_u64(w, fg, de)`, with `fg = [f, g]` and
//!   `de = [d, e]`) runs the `T1` half of rounds t and t+1. Given
//!   `w = [g + wk[1], h + wk[0]]`, it returns `[T1(t+1), T1(t)]`, computing
//!   the intermediate `e` of round t+1 as `d + T1(t)` itself.
//! - `SHA512H2` (`vsha512h2q_u64(t1, cd, ab)`) adds `Sigma0` and `Maj` to
//!   those `T1` values and returns the new `[a, b]` after both rounds.
//! - After the two rounds `[e, f]` is `cd + [T1(t+1), T1(t)]`, `[c, d]` is the
//!   old `[a, b]` and `[g, h]` the old `[e, f]`.
//! - `SHA512SU0` (`vsha512su0q_u64(w0, w1)`) adds `sigma0` of `W[t-15]` to
//!   `W[t-16]` for two words, and `SHA512SU1` (`vsha512su1q_u64(x, w2, w7)`)
//!   adds `sigma1` of `W[t-2]` and `W[t-7]`, giving the next two schedule
//!   words.
//!
//! The vectors are built from values with `vdupq_n_u64` and `vsetq_lane_u64`
//! rather than loaded through pointers, so the only `unsafe` is the call into
//! the `#[target_feature]` function after the CPU check.

use std::arch::aarch64::{
    uint64x2_t, vaddq_u64, vdupq_n_u64, vextq_u64, vgetq_lane_u64, vsetq_lane_u64, vsha512h2q_u64,
    vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64,
};

use super::Sha3;
use crate::sha512::{BLOCK, K};

impl Sha3 {
    /// Compresses every 128-byte block of `blocks`, in order, into `state`
    /// with the SHA-512 instructions. `blocks.len()` is a multiple of 128.
    pub(crate) fn compress_sha512(self, state: &mut [u64; 8], blocks: &[u8]) {
        debug_assert_eq!(blocks.len() % BLOCK, 0);
        // SAFETY: `compress_blocks` needs the `neon` and `sha3` target
        // features. `self` is a `Sha3`, which only `Sha3::detect` constructs,
        // and only after `is_aarch64_feature_detected!("sha3")` returned true
        // on this CPU; Rust's AArch64 `sha3` feature stands for FEAT_SHA512
        // together with FEAT_SHA3, and the SHA-512 intrinsics require exactly
        // it. `neon` is part of the AArch64 baseline and is implied by `sha3`.
        // The function's body is safe code.
        unsafe { compress_blocks(state, blocks) }
    }
}

/// A vector of two words, `words[0]` in lane 0.
#[inline]
#[target_feature(enable = "neon")]
fn vector(words: [u64; 2]) -> uint64x2_t {
    vsetq_lane_u64::<1>(words[1], vdupq_n_u64(words[0]))
}

/// The two big-endian words at `bytes[16 * index..16 * index + 16]`.
#[inline]
#[target_feature(enable = "neon")]
fn message_words(bytes: &[u8], index: usize) -> uint64x2_t {
    let pair = &bytes[16 * index..16 * index + 16];
    vector([
        u64::from_be_bytes(pair[..8].try_into().expect("eight bytes")),
        u64::from_be_bytes(pair[8..].try_into().expect("eight bytes")),
    ])
}

#[target_feature(enable = "neon,sha3")]
fn compress_blocks(state: &mut [u64; 8], blocks: &[u8]) {
    let mut constants = [vdupq_n_u64(0); 40];
    for (pair, lanes) in constants.iter_mut().enumerate() {
        *lanes = vector([K[2 * pair], K[2 * pair + 1]]);
    }
    let mut ab = vector([state[0], state[1]]);
    let mut cd = vector([state[2], state[3]]);
    let mut ef = vector([state[4], state[5]]);
    let mut gh = vector([state[6], state[7]]);

    for block in blocks.chunks_exact(BLOCK) {
        // `schedule[i % 8]` holds W[2i..2i+2] while rounds 2i..2i+2 run.
        let mut schedule = [
            message_words(block, 0),
            message_words(block, 1),
            message_words(block, 2),
            message_words(block, 3),
            message_words(block, 4),
            message_words(block, 5),
            message_words(block, 6),
            message_words(block, 7),
        ];
        let start = (ab, cd, ef, gh);
        for (pair, &k) in constants.iter().enumerate() {
            let wk = vaddq_u64(schedule[pair % 8], k);
            // [g + wk[1], h + wk[0]].
            let w = vaddq_u64(vextq_u64::<1>(wk, wk), gh);
            let t1 = vsha512hq_u64(w, vextq_u64::<1>(ef, gh), vextq_u64::<1>(cd, ef));
            let next_ef = vaddq_u64(cd, t1);
            let next_ab = vsha512h2q_u64(t1, cd, ab);
            (ab, cd, ef, gh) = (next_ab, ab, next_ef, ef);
            if pair < 32 {
                // W[2(pair+8)..]: from W[2pair..], W[2(pair+1)..] (sigma0 of
                // W[t-15]), W[2(pair+4)+1..] (W[t-7]) and W[2(pair+7)..]
                // (sigma1 of W[t-2]).
                schedule[pair % 8] = vsha512su1q_u64(
                    vsha512su0q_u64(schedule[pair % 8], schedule[(pair + 1) % 8]),
                    schedule[(pair + 7) % 8],
                    vextq_u64::<1>(schedule[(pair + 4) % 8], schedule[(pair + 5) % 8]),
                );
            }
        }
        ab = vaddq_u64(ab, start.0);
        cd = vaddq_u64(cd, start.1);
        ef = vaddq_u64(ef, start.2);
        gh = vaddq_u64(gh, start.3);
    }

    *state = [
        vgetq_lane_u64::<0>(ab),
        vgetq_lane_u64::<1>(ab),
        vgetq_lane_u64::<0>(cd),
        vgetq_lane_u64::<1>(cd),
        vgetq_lane_u64::<0>(ef),
        vgetq_lane_u64::<1>(ef),
        vgetq_lane_u64::<0>(gh),
        vgetq_lane_u64::<1>(gh),
    ];
}
