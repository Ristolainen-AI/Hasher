//! The SHA-1 compression function (NIST FIPS 180-4 section 6.1.2) with the
//! ARMv8 Cryptographic Extension SHA-1 instructions.
//!
//! The instructions work on four 32-bit lanes, lane 0 first, and on `e` as a
//! separate scalar:
//!
//! - `SHA1C`, `SHA1P` and `SHA1M` (`vsha1cq_u32(abcd, e, wk)` and the `p` and
//!   `m` forms) run four rounds with the choose, parity and majority function
//!   (FIPS 180-4 section 4.1.1) and return the new `a, b, c, d`. `wk` holds
//!   `W[t] + K[t]` for the four rounds.
//! - After four rounds the new `e` is the old `a` rotated left by 30, which
//!   `SHA1H` (`vsha1h_u32(a)`) computes.
//! - `SHA1SU0` (`vsha1su0q_u32(w0, w1, w2)`) gives
//!   `W[t-16] ^ W[t-14] ^ W[t-8]` for four words, and `SHA1SU1`
//!   (`vsha1su1q_u32(x, w3)`) xors in `W[t-3]` and rotates left by one,
//!   computing the fourth lane from the first new word, giving the next four
//!   schedule words.
//!
//! The vectors are built from values with `vdupq_n_u32` and `vsetq_lane_u32`
//! rather than loaded through pointers, so the only `unsafe` is the call into
//! the `#[target_feature]` function after the CPU check.

use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, vgetq_lane_u32, vsetq_lane_u32, vsha1cq_u32, vsha1h_u32,
    vsha1mq_u32, vsha1pq_u32, vsha1su0q_u32, vsha1su1q_u32,
};

use super::Sha2;
use crate::sha1::{BLOCK, ROUND_CONSTANTS};

impl Sha2 {
    /// Compresses every 64-byte block of `blocks`, in order, into `state`
    /// with the SHA-1 instructions. `blocks.len()` is a multiple of 64.
    pub(crate) fn compress_sha1(self, state: &mut [u32; 5], blocks: &[u8]) {
        debug_assert_eq!(blocks.len() % BLOCK, 0);
        // SAFETY: `compress_blocks` needs the `neon` and `sha2` target
        // features. `self` is a `Sha2`, which only `Sha2::detect` constructs,
        // and only after `is_aarch64_feature_detected!("sha2")` returned true
        // on this CPU; Rust's AArch64 `sha2` feature covers the SHA-1
        // instructions (FEAT_SHA1) as well as SHA-256, and the SHA-1
        // intrinsics require exactly it. `neon` is part of the AArch64
        // baseline and is implied by `sha2`. The function's body is safe code.
        unsafe { compress_blocks(state, blocks) }
    }
}

/// A vector of four words, `words[0]` in lane 0.
#[inline]
#[target_feature(enable = "neon")]
fn vector(words: [u32; 4]) -> uint32x4_t {
    let lanes = vdupq_n_u32(words[0]);
    let lanes = vsetq_lane_u32::<1>(words[1], lanes);
    let lanes = vsetq_lane_u32::<2>(words[2], lanes);
    vsetq_lane_u32::<3>(words[3], lanes)
}

/// The four big-endian words at `bytes[16 * index..16 * index + 16]`.
#[inline]
#[target_feature(enable = "neon")]
fn message_words(bytes: &[u8], index: usize) -> uint32x4_t {
    let mut words = [0; 4];
    for (word, chunk) in words
        .iter_mut()
        .zip(bytes[16 * index..16 * index + 16].chunks_exact(4))
    {
        *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    vector(words)
}

#[target_feature(enable = "neon,sha2")]
fn compress_blocks(state: &mut [u32; 5], blocks: &[u8]) {
    let constants = [
        vdupq_n_u32(ROUND_CONSTANTS[0]),
        vdupq_n_u32(ROUND_CONSTANTS[1]),
        vdupq_n_u32(ROUND_CONSTANTS[2]),
        vdupq_n_u32(ROUND_CONSTANTS[3]),
    ];
    let mut abcd = vector([state[0], state[1], state[2], state[3]]);
    let mut e = state[4];

    for block in blocks.chunks_exact(BLOCK) {
        // `schedule[g % 4]` holds W[4g..4g+4] while rounds 4g..4g+4 run.
        let mut schedule = [
            message_words(block, 0),
            message_words(block, 1),
            message_words(block, 2),
            message_words(block, 3),
        ];
        let (start_abcd, start_e) = (abcd, e);
        for group in 0..20 {
            // Rounds 0-19, 20-39, 40-59 and 60-79 share a function and a constant.
            let wk = vaddq_u32(schedule[group % 4], constants[group / 5]);
            let next_e = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
            abcd = match group / 5 {
                0 => vsha1cq_u32(abcd, e, wk),
                2 => vsha1mq_u32(abcd, e, wk),
                _ => vsha1pq_u32(abcd, e, wk),
            };
            e = next_e;
            if group < 16 {
                // W[4(group+4)..]: from W[4group..], W[4(group+1)..],
                // W[4(group+2)..] and W[4(group+3)..].
                schedule[group % 4] = vsha1su1q_u32(
                    vsha1su0q_u32(
                        schedule[group % 4],
                        schedule[(group + 1) % 4],
                        schedule[(group + 2) % 4],
                    ),
                    schedule[(group + 3) % 4],
                );
            }
        }
        abcd = vaddq_u32(abcd, start_abcd);
        e = e.wrapping_add(start_e);
    }

    *state = [
        vgetq_lane_u32::<0>(abcd),
        vgetq_lane_u32::<1>(abcd),
        vgetq_lane_u32::<2>(abcd),
        vgetq_lane_u32::<3>(abcd),
        e,
    ];
}
