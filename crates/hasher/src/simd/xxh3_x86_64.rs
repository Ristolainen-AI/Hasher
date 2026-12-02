//! XXH3-64 and XXH3-128 stripe accumulation and scrambling with SSE2.
//!
//! Written from the xxHash specification's description of XXH3 (`doc/xxhash_spec.md`
//! in the xxHash repository, "XXH3 Algorithm Overview", steps 2-1 `accumulate`
//! and 2-2 `round_scramble`), with the same structure as the NEON back end in
//! `xxh3_aarch64.rs`. The eight 64-bit accumulators are four 128-bit vectors,
//! lanes `2j` and `2j + 1` in vector `j`. Per stripe, each vector takes two
//! input words and XORs them with two secret words; `_mm_mul_epu32` multiplies
//! the low 32-bit halves of the two 64-bit lanes of one vector by those of
//! another into two 64-bit products, so the keyed vector is multiplied by a
//! copy of itself with the high halves moved down (`_mm_shuffle_epi32`). The
//! scramble's multiply of a 64-bit lane by the 32-bit `PRIME32_1` is two such
//! multiplies, of the low and high halves, the second shifted up by 32 bits.
//! Only SSE2 instructions, part of the x86-64 baseline, are used.
//!
//! As in the NEON back end, the additions of each input word to the
//! neighbouring accumulator (lane `i ^ 1`) involve nothing but the input, so
//! they commute with every other step up to the next scramble: the raw input
//! vectors are added into four separate sums, which are added, with their two
//! lanes swapped, to the accumulators before each scramble and on return.
//!
//! The secret words for a stripe start at an 8-byte offset that alternates
//! between even and odd word positions, so both alignments are built once per
//! call, as vectors, from the caller's words. Every vector is built from
//! values (`_mm_set_epi64x` of words read with `u64::from_le_bytes`) and read
//! back with `_mm_cvtsi128_si64`, never through a pointer, so the only
//! `unsafe` is the call into the `#[target_feature]` function. The small- and
//! medium-input algorithms, the last stripe and the final merges stay with
//! the portable code in `xxh3.rs`.

use std::arch::x86_64::{
    __m128i, _mm_add_epi64, _mm_cvtsi128_si64, _mm_mul_epu32, _mm_set_epi64x, _mm_setzero_si128,
    _mm_shuffle_epi32, _mm_slli_epi64, _mm_srli_epi64, _mm_unpackhi_epi64, _mm_xor_si128,
};

use super::Sse2;
use crate::xxh3::{
    PRIME32_1, SCRAMBLE_SECRET_OFFSET, SECRET_CONSUME_RATE, SECRET_WORDS, STRIPE_LEN,
    STRIPES_PER_BLOCK,
};

/// The bytes of a whole block of stripes.
const BLOCK_LEN: usize = STRIPES_PER_BLOCK * STRIPE_LEN;

/// `_mm_shuffle_epi32` selector moving the high 32 bits of each 64-bit lane
/// to its low 32 bits (`_MM_SHUFFLE(0, 3, 0, 1)`).
const HIGH_HALVES: i32 = 0x31;
/// `_mm_shuffle_epi32` selector swapping the two 64-bit lanes
/// (`_MM_SHUFFLE(1, 0, 3, 2)`).
const SWAP_LANES: i32 = 0x4E;

/// The secret pairs a stripe or the scramble needs, both alignments.
struct Keys {
    /// `even[k]` holds secret words `2k` and `2k + 1`.
    even: [__m128i; SECRET_WORDS / 2],
    /// `odd[k]` holds secret words `2k + 1` and `2k + 2`.
    odd: [__m128i; SECRET_WORDS / 2 - 1],
}

impl Sse2 {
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
        // SAFETY: `consume` needs the `sse2` target feature. `self` is an
        // `Sse2`, which only `Sse2::detect` constructs, and only after
        // `is_x86_feature_detected!("sse2")` returned true on this CPU (SSE2
        // is also part of the x86-64 baseline). The function's body is safe
        // code.
        unsafe { consume(lanes, stripes_in_block, stripes, secret) }
    }
}

/// A vector of two words, `low` in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
fn pair(low: u64, high: u64) -> __m128i {
    _mm_set_epi64x(high as i64, low as i64)
}

/// Sixteen bytes as two little-endian words, the first in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
fn load(bytes: &[u8]) -> __m128i {
    let value = u128::from_le_bytes(bytes.try_into().expect("16 XXH3 bytes"));
    pair(value as u64, (value >> 64) as u64)
}

/// Step 2-1 for one stripe at position `stripe` within its block, without
/// the additions to the neighbouring lanes, which go into `sums`.
#[inline]
#[target_feature(enable = "sse2")]
fn accumulate(
    acc: &mut [__m128i; 4],
    sums: &mut [__m128i; 4],
    bytes: &[u8],
    keys: &Keys,
    stripe: usize,
) {
    let first = stripe * SECRET_CONSUME_RATE / 16;
    let table: &[__m128i] = if stripe.is_multiple_of(2) {
        &keys.even
    } else {
        &keys.odd
    };
    for (j, word_pair) in bytes.chunks_exact(16).enumerate() {
        let data = load(word_pair);
        let keyed = _mm_xor_si128(data, table[first + j]);
        let product = _mm_mul_epu32(keyed, _mm_shuffle_epi32::<HIGH_HALVES>(keyed));
        sums[j] = _mm_add_epi64(sums[j], data);
        acc[j] = _mm_add_epi64(acc[j], product);
    }
}

/// Adds the input sums to the accumulators, each input word to the
/// neighbouring lane, and clears the sums.
#[inline]
#[target_feature(enable = "sse2")]
fn add_sums(acc: &mut [__m128i; 4], sums: &mut [__m128i; 4]) {
    for (lane, sum) in acc.iter_mut().zip(sums.iter_mut()) {
        *lane = _mm_add_epi64(*lane, _mm_shuffle_epi32::<SWAP_LANES>(*sum));
        *sum = _mm_setzero_si128();
    }
}

/// Step 2-2: `acc ^= acc >> 47; acc ^= secret; acc *= PRIME32_1` per lane.
#[inline]
#[target_feature(enable = "sse2")]
fn scramble(acc: &mut [__m128i; 4], keys: &Keys) {
    let prime = pair(PRIME32_1, PRIME32_1);
    let first = SCRAMBLE_SECRET_OFFSET / 16;
    for (j, lane) in acc.iter_mut().enumerate() {
        let mut value = _mm_xor_si128(*lane, _mm_srli_epi64::<47>(*lane));
        value = _mm_xor_si128(value, keys.even[first + j]);
        let low = _mm_mul_epu32(value, prime);
        let high = _mm_mul_epu32(_mm_shuffle_epi32::<HIGH_HALVES>(value), prime);
        *lane = _mm_add_epi64(low, _mm_slli_epi64::<32>(high));
    }
}

/// Lane 0 and lane 1 of `vector`.
#[inline]
#[target_feature(enable = "sse2")]
fn words(vector: __m128i) -> (u64, u64) {
    (
        _mm_cvtsi128_si64(vector) as u64,
        _mm_cvtsi128_si64(_mm_unpackhi_epi64(vector, vector)) as u64,
    )
}

#[target_feature(enable = "sse2")]
fn consume(
    lanes: &mut [u64; 8],
    stripes_in_block: &mut usize,
    stripes: &[u8],
    secret: &[u64; SECRET_WORDS],
) {
    debug_assert_eq!(stripes.len() % STRIPE_LEN, 0);
    let mut even = [_mm_setzero_si128(); SECRET_WORDS / 2];
    for (k, key) in even.iter_mut().enumerate() {
        *key = pair(secret[2 * k], secret[2 * k + 1]);
    }
    let mut odd = [_mm_setzero_si128(); SECRET_WORDS / 2 - 1];
    for (k, key) in odd.iter_mut().enumerate() {
        *key = pair(secret[2 * k + 1], secret[2 * k + 2]);
    }
    let keys = Keys { even, odd };

    let mut acc = [
        pair(lanes[0], lanes[1]),
        pair(lanes[2], lanes[3]),
        pair(lanes[4], lanes[5]),
        pair(lanes[6], lanes[7]),
    ];
    let mut sums = [_mm_setzero_si128(); 4];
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
        (lanes[2 * j], lanes[2 * j + 1]) = words(*vector);
    }
}

#[cfg(test)]
mod tests {
    use super::Sse2;
    use crate::xxh3::back_end_tests::check_consume;

    #[test]
    fn stripes_match_the_portable_steps_from_every_position() {
        // SSE2 is part of the x86-64 baseline, so the test cannot pass
        // vacuously.
        let sse2 = Sse2::detect().expect("SSE2 is part of the x86-64 baseline");
        check_consume(|lanes, position, stripes, secret| {
            sse2.xxh3_consume(lanes, position, stripes, secret);
        });
    }
}
