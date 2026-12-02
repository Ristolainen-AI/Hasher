//! XXH3-64 and XXH3-128 stripe accumulation and scrambling with NEON.
//!
//! Written from the xxHash specification's description of XXH3 (`doc/xxhash_spec.md`
//! in the xxHash repository, "XXH3 Algorithm Overview", steps 2-1 `accumulate`
//! and 2-2 `round_scramble`). The eight 64-bit accumulators are four 128-bit
//! vectors, lanes `2j` and `2j + 1` in vector `j`. Per stripe, each vector
//! takes two input words, XORs them with two secret words, and adds the
//! product of the low and high 32-bit halves of each keyed word with one
//! widening multiply-accumulate (`vmlal_u32`). The scramble's multiply of a
//! 64-bit lane by the 32-bit `PRIME32_1` is two widening multiplies, of the
//! low and high halves, the second shifted up by 32 bits.
//!
//! The specification also adds each input word to the neighbouring
//! accumulator (lane `i ^ 1`). Those additions involve nothing but the input,
//! so they commute with every other step up to the next scramble: this back
//! end adds the raw input vectors into four separate sums and adds the sums,
//! with their two lanes swapped, to the accumulators before each scramble and
//! on return. The result is the same; the input words enter the vector
//! registers once instead of twice.
//!
//! The secret words for a stripe start at an 8-byte offset that alternates
//! between even and odd word positions, so both alignments are built once per
//! call, as vectors, from the caller's words. The input bytes enter as values
//! (`u128::from_le_bytes`), so the only `unsafe` is the call into the
//! `#[target_feature]` function. The small- and medium-input algorithms, the
//! last stripe and the final merges stay with the portable code in `xxh3.rs`.

use std::arch::aarch64::{
    uint64x2_t, vaddq_u64, vcombine_u64, vcreate_u64, vdupq_n_u64, veorq_u64, vextq_u64,
    vgetq_lane_u64, vmlal_n_u32, vmlal_u32, vmovn_u64, vmull_n_u32, vshlq_n_u64, vshrn_n_u64,
    vshrq_n_u64,
};

use super::Neon;
use crate::xxh3::{
    PRIME32_1, SCRAMBLE_SECRET_OFFSET, SECRET_CONSUME_RATE, SECRET_WORDS, STRIPE_LEN,
    STRIPES_PER_BLOCK,
};

/// The bytes of a whole block of stripes.
const BLOCK_LEN: usize = STRIPES_PER_BLOCK * STRIPE_LEN;

/// The secret pairs a stripe or the scramble needs, both alignments.
struct Keys {
    /// `even[k]` holds secret words `2k` and `2k + 1`.
    even: [uint64x2_t; SECRET_WORDS / 2],
    /// `odd[k]` holds secret words `2k + 1` and `2k + 2`.
    odd: [uint64x2_t; SECRET_WORDS / 2 - 1],
}

impl Neon {
    /// Consumes `stripes`, a whole number of stripes none of which is the
    /// last stripe of the input, into `lanes`, scrambling after each full
    /// block; `stripes_in_block` is the position within the current block
    /// before and after. `secret` is the secret as little-endian words, with
    /// the seed already applied. The same as the portable
    /// `Accumulators::consume_with`.
    pub(crate) fn xxh3_consume(
        self,
        lanes: &mut [u64; 8],
        stripes_in_block: &mut usize,
        stripes: &[u8],
        secret: &[u64; SECRET_WORDS],
    ) {
        // SAFETY: `consume` needs the `neon` target feature. `self` is a
        // `Neon`, which only `Neon::detect` constructs, and only after
        // `is_aarch64_feature_detected!("neon")` returned true on this CPU
        // (NEON, FEAT_AdvSIMD, is also part of the AArch64 baseline). The
        // function's body is safe code.
        unsafe { consume(lanes, stripes_in_block, stripes, secret) }
    }
}

/// A vector of two words, `low` in lane 0.
#[inline]
#[target_feature(enable = "neon")]
fn pair(low: u64, high: u64) -> uint64x2_t {
    vcombine_u64(vcreate_u64(low), vcreate_u64(high))
}

/// Sixteen bytes as two little-endian words, the first in lane 0.
#[inline]
#[target_feature(enable = "neon")]
fn load(bytes: &[u8]) -> uint64x2_t {
    let value = u128::from_le_bytes(bytes.try_into().expect("16 XXH3 bytes"));
    pair(value as u64, (value >> 64) as u64)
}

/// Step 2-1 for one stripe at position `stripe` within its block, without
/// the additions to the neighbouring lanes, which go into `sums`.
#[inline]
#[target_feature(enable = "neon")]
fn accumulate(
    acc: &mut [uint64x2_t; 4],
    sums: &mut [uint64x2_t; 4],
    bytes: &[u8],
    keys: &Keys,
    stripe: usize,
) {
    let first = stripe * SECRET_CONSUME_RATE / 16;
    let table: &[uint64x2_t] = if stripe.is_multiple_of(2) {
        &keys.even
    } else {
        &keys.odd
    };
    for (j, word_pair) in bytes.chunks_exact(16).enumerate() {
        let data = load(word_pair);
        let keyed = veorq_u64(data, table[first + j]);
        sums[j] = vaddq_u64(sums[j], data);
        acc[j] = vmlal_u32(acc[j], vmovn_u64(keyed), vshrn_n_u64::<32>(keyed));
    }
}

/// Adds the input sums to the accumulators, each input word to the
/// neighbouring lane, and clears the sums.
#[inline]
#[target_feature(enable = "neon")]
fn add_sums(acc: &mut [uint64x2_t; 4], sums: &mut [uint64x2_t; 4]) {
    for (lane, sum) in acc.iter_mut().zip(sums.iter_mut()) {
        *lane = vaddq_u64(*lane, vextq_u64::<1>(*sum, *sum));
        *sum = vdupq_n_u64(0);
    }
}

/// Step 2-2: `acc ^= acc >> 47; acc ^= secret; acc *= PRIME32_1` per lane.
#[inline]
#[target_feature(enable = "neon")]
fn scramble(acc: &mut [uint64x2_t; 4], keys: &Keys) {
    let prime = PRIME32_1 as u32;
    let first = SCRAMBLE_SECRET_OFFSET / 16;
    for (j, lane) in acc.iter_mut().enumerate() {
        let mut value = veorq_u64(*lane, vshrq_n_u64::<47>(*lane));
        value = veorq_u64(value, keys.even[first + j]);
        let high = vmull_n_u32(vshrn_n_u64::<32>(value), prime);
        *lane = vmlal_n_u32(vshlq_n_u64::<32>(high), vmovn_u64(value), prime);
    }
}

#[target_feature(enable = "neon")]
fn consume(
    lanes: &mut [u64; 8],
    stripes_in_block: &mut usize,
    stripes: &[u8],
    secret: &[u64; SECRET_WORDS],
) {
    debug_assert_eq!(stripes.len() % STRIPE_LEN, 0);
    let mut even = [vdupq_n_u64(0); SECRET_WORDS / 2];
    for (k, key) in even.iter_mut().enumerate() {
        *key = pair(secret[2 * k], secret[2 * k + 1]);
    }
    let mut odd = [vdupq_n_u64(0); SECRET_WORDS / 2 - 1];
    for (k, key) in odd.iter_mut().enumerate() {
        *key = vextq_u64::<1>(even[k], even[k + 1]);
    }
    let keys = Keys { even, odd };

    let mut acc = [
        pair(lanes[0], lanes[1]),
        pair(lanes[2], lanes[3]),
        pair(lanes[4], lanes[5]),
        pair(lanes[6], lanes[7]),
    ];
    let mut sums = [vdupq_n_u64(0); 4];
    let mut position = *stripes_in_block;
    let mut rest = stripes;
    while rest.len() >= STRIPE_LEN {
        if position == 0 && rest.len() >= BLOCK_LEN {
            // A whole block from its start: no position check per stripe.
            let (block, tail) = rest.split_at(BLOCK_LEN);
            for (stripe, bytes) in block.chunks_exact(STRIPE_LEN).enumerate() {
                accumulate(&mut acc, &mut sums, bytes, &keys, stripe);
            }
            add_sums(&mut acc, &mut sums);
            scramble(&mut acc, &keys);
            rest = tail;
            continue;
        }
        let (bytes, tail) = rest.split_at(STRIPE_LEN);
        accumulate(&mut acc, &mut sums, bytes, &keys, position);
        position += 1;
        if position == STRIPES_PER_BLOCK {
            add_sums(&mut acc, &mut sums);
            scramble(&mut acc, &keys);
            position = 0;
        }
        rest = tail;
    }
    add_sums(&mut acc, &mut sums);
    *stripes_in_block = position;
    for (j, vector) in acc.iter().enumerate() {
        lanes[2 * j] = vgetq_lane_u64::<0>(*vector);
        lanes[2 * j + 1] = vgetq_lane_u64::<1>(*vector);
    }
}

#[cfg(test)]
mod tests {
    use super::Neon;
    use crate::xxh3::back_end_tests::check_consume;

    #[test]
    fn stripes_match_the_portable_steps_from_every_position() {
        let neon = Neon::detect();
        // Every Apple silicon Mac has NEON, so the test cannot pass
        // vacuously there.
        #[cfg(target_os = "macos")]
        assert!(neon.is_some());
        let Some(neon) = neon else { return };
        check_consume(|lanes, position, stripes, secret| {
            neon.xxh3_consume(lanes, position, stripes, secret);
        });
    }
}
