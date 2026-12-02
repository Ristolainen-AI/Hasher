//! The SHA-256 compression function (NIST FIPS 180-4 section 6.2.2) with the
//! ARMv8 Cryptographic Extension SHA-2 instructions, for SHA-256 and SHA-224.
//!
//! The instructions work on four 32-bit lanes, lane 0 first:
//!
//! - `SHA256H` (`vsha256hq_u32(abcd, efgh, wk)`) runs four rounds and returns
//!   the new `a, b, c, d`; `SHA256H2` (`vsha256h2q_u32(efgh, abcd, wk)`), given
//!   the same inputs with the old `abcd`, returns the new `e, f, g, h`. `wk`
//!   holds `W[t] + K[t]` for the four rounds.
//! - `SHA256SU0` (`vsha256su0q_u32(w0, w1)`) adds `sigma0` of `W[t-15]` to
//!   `W[t-16]` for four words, and `SHA256SU1` (`vsha256su1q_u32(x, w2, w3)`)
//!   adds `W[t-7]` and `sigma1` of `W[t-2]`, giving the next four schedule words.
//!
//! The vectors are built from values with `vdupq_n_u32` and `vsetq_lane_u32`
//! rather than loaded through pointers, so the only `unsafe` is the call into
//! the `#[target_feature]` function after the CPU check.

use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, vgetq_lane_u32, vsetq_lane_u32, vsha256h2q_u32,
    vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32,
};

use super::Sha2;
use crate::sha256::{BLOCK_LEN, ROUND_CONSTANTS};

impl Sha2 {
    /// Compresses every 64-byte block of `blocks`, in order, into `state`.
    /// `blocks.len()` is a multiple of 64.
    pub(crate) fn compress(self, state: &mut [u32; 8], blocks: &[u8]) {
        debug_assert_eq!(blocks.len() % BLOCK_LEN, 0);
        // SAFETY: `compress_blocks` needs the `neon` and `sha2` target
        // features. `self` is a `Sha2`, which only `Sha2::detect` constructs,
        // and only after `is_aarch64_feature_detected!("sha2")` returned true
        // on this CPU; `neon` is part of the AArch64 baseline and is implied
        // by `sha2`. The function's body is safe code.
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
fn compress_blocks(state: &mut [u32; 8], blocks: &[u8]) {
    let mut constants = [vdupq_n_u32(0); 16];
    for (group, lanes) in constants.iter_mut().enumerate() {
        let k = &ROUND_CONSTANTS[4 * group..4 * group + 4];
        *lanes = vector([k[0], k[1], k[2], k[3]]);
    }
    let mut abcd = vector([state[0], state[1], state[2], state[3]]);
    let mut efgh = vector([state[4], state[5], state[6], state[7]]);

    for block in blocks.chunks_exact(BLOCK_LEN) {
        // `schedule[i % 4]` holds W[4i..4i+4] while rounds 4i..4i+4 run.
        let mut schedule = [
            message_words(block, 0),
            message_words(block, 1),
            message_words(block, 2),
            message_words(block, 3),
        ];
        let (start_abcd, start_efgh) = (abcd, efgh);
        for (group, &k) in constants.iter().enumerate() {
            let wk = vaddq_u32(schedule[group % 4], k);
            let previous_abcd = abcd;
            abcd = vsha256hq_u32(abcd, efgh, wk);
            efgh = vsha256h2q_u32(efgh, previous_abcd, wk);
            if group < 12 {
                // W[4(group+4)..]: from W[4group..], W[4(group+1)..],
                // W[4(group+2)..] and W[4(group+3)..].
                schedule[group % 4] = vsha256su1q_u32(
                    vsha256su0q_u32(schedule[group % 4], schedule[(group + 1) % 4]),
                    schedule[(group + 2) % 4],
                    schedule[(group + 3) % 4],
                );
            }
        }
        abcd = vaddq_u32(abcd, start_abcd);
        efgh = vaddq_u32(efgh, start_efgh);
    }

    *state = [
        vgetq_lane_u32::<0>(abcd),
        vgetq_lane_u32::<1>(abcd),
        vgetq_lane_u32::<2>(abcd),
        vgetq_lane_u32::<3>(abcd),
        vgetq_lane_u32::<0>(efgh),
        vgetq_lane_u32::<1>(efgh),
        vgetq_lane_u32::<2>(efgh),
        vgetq_lane_u32::<3>(efgh),
    ];
}
