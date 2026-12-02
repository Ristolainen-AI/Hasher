//! BLAKE3 with SSE2: four whole chunks compressed side by side.
//!
//! Written from "BLAKE3: one function, fast everywhere" (O'Connor, Aumasson,
//! Neves and Wilcox-O'Hearn): the compression function of section 2.2, the
//! chunk chaining of section 2.4, and the SIMD arrangement of section 5.3,
//! which puts one input per vector lane rather than vectorising within a
//! single compression, with the same structure as the NEON back end in
//! `blake3_aarch64.rs`. The sixteen state words of a compression are sixteen
//! 128-bit vectors, lane `i` holding the state of chunk `i` of the group, so
//! every vector operation advances all four chunks at once and the message
//! permutation is only a renaming of vectors (`blake3::SCHEDULE`). Each lane
//! has its own chunk counter; the block length (always 64 inside a whole
//! chunk) and the flags (CHUNK_START on the first block, CHUNK_END on the
//! last) are the same in every lane.
//!
//! Only SSE2 instructions, part of the x86-64 baseline, are used: the
//! rotations by 12, 8 and 7 bits are a right shift ORed with a left shift,
//! the rotation by 16 swaps the 16-bit halves of each word
//! (`_mm_shufflelo_epi16` and `_mm_shufflehi_epi16`), and the 4 x 4 transpose
//! that brings the message words into the lanes is two rounds of unpack
//! operations. SSSE3's byte shuffle would save an instruction in two of the
//! rotations, at the price of a token that detects more features.
//!
//! Every vector is built from values (`_mm_set_epi32` of words read with
//! `u32::from_le_bytes`) and read back with `_mm_cvtsi128_si32`, never
//! through a pointer, so the only `unsafe` is the call into the
//! `#[target_feature]` function. Parent nodes stay with the portable code in
//! `blake3.rs`: they are one compression in sixteen, and the caller merges
//! the four chaining values with its own stack.

use std::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_cvtsi128_si32, _mm_or_si128, _mm_set_epi32, _mm_set1_epi32,
    _mm_setzero_si128, _mm_shuffle_epi32, _mm_shufflehi_epi16, _mm_shufflelo_epi16, _mm_slli_epi32,
    _mm_srli_epi32, _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64,
    _mm_xor_si128,
};

use super::Sse2;
use crate::blake3::{BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START, GROUP_LEN, IV, LANES, SCHEDULE};

/// `_mm_shufflelo_epi16` / `_mm_shufflehi_epi16` selector swapping the two
/// 16-bit halves of each 32-bit word (`_MM_SHUFFLE(2, 3, 0, 1)`).
const SWAP_HALVES: i32 = 0xB1;

impl Sse2 {
    /// The non-root chaining values of the four whole chunks in `group`
    /// (`GROUP_LEN` bytes), with chunk counters `counter` to `counter + 3`.
    pub(crate) fn blake3_chunks4(self, group: &[u8; GROUP_LEN], counter: u64) -> [[u32; 8]; 4] {
        // SAFETY: `hash4` needs the `sse2` target feature. `self` is an
        // `Sse2`, which only `Sse2::detect` constructs, and only after
        // `is_x86_feature_detected!("sse2")` returned true on this CPU (SSE2
        // is also part of the x86-64 baseline, and Rust's `sse2` implies no
        // other feature). The function's body is safe code.
        unsafe { hash4(group, counter) }
    }
}

/// A vector of four words, `words[0]` in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
fn vector(words: [u32; 4]) -> __m128i {
    // `_mm_set_epi32` takes the highest lane first.
    _mm_set_epi32(
        words[3] as i32,
        words[2] as i32,
        words[1] as i32,
        words[0] as i32,
    )
}

/// The same word in every lane.
#[inline]
#[target_feature(enable = "sse2")]
fn splat(word: u32) -> __m128i {
    _mm_set1_epi32(word as i32)
}

/// Sixteen bytes as four little-endian words, the first in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
fn load(bytes: &[u8; 16]) -> __m128i {
    vector(std::array::from_fn(|i| {
        u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().expect("4 bytes"))
    }))
}

/// The 4 x 4 transpose: lane `j` of output `i` is lane `i` of input `j`.
#[inline]
#[target_feature(enable = "sse2")]
fn transpose(rows: [__m128i; 4]) -> [__m128i; 4] {
    // Lanes 0 and 1 of rows 0 and 1 interleaved, and so on.
    let t0 = _mm_unpacklo_epi32(rows[0], rows[1]);
    let t1 = _mm_unpackhi_epi32(rows[0], rows[1]);
    let t2 = _mm_unpacklo_epi32(rows[2], rows[3]);
    let t3 = _mm_unpackhi_epi32(rows[2], rows[3]);
    [
        _mm_unpacklo_epi64(t0, t2),
        _mm_unpackhi_epi64(t0, t2),
        _mm_unpacklo_epi64(t1, t3),
        _mm_unpackhi_epi64(t1, t3),
    ]
}

#[inline]
#[target_feature(enable = "sse2")]
fn rotate16(x: __m128i) -> __m128i {
    _mm_shufflehi_epi16::<SWAP_HALVES>(_mm_shufflelo_epi16::<SWAP_HALVES>(x))
}

#[inline]
#[target_feature(enable = "sse2")]
fn rotate12(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi32::<12>(x), _mm_slli_epi32::<20>(x))
}

#[inline]
#[target_feature(enable = "sse2")]
fn rotate8(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi32::<8>(x), _mm_slli_epi32::<24>(x))
}

#[inline]
#[target_feature(enable = "sse2")]
fn rotate7(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi32::<7>(x), _mm_slli_epi32::<25>(x))
}

/// The quarter-round G (section 2.2) in every lane.
#[inline]
#[target_feature(enable = "sse2")]
#[allow(clippy::too_many_arguments)]
fn g(v: &mut [__m128i; 16], a: usize, b: usize, c: usize, d: usize, x: __m128i, y: __m128i) {
    v[a] = _mm_add_epi32(_mm_add_epi32(v[a], v[b]), x);
    v[d] = rotate16(_mm_xor_si128(v[d], v[a]));
    v[c] = _mm_add_epi32(v[c], v[d]);
    v[b] = rotate12(_mm_xor_si128(v[b], v[c]));
    v[a] = _mm_add_epi32(_mm_add_epi32(v[a], v[b]), y);
    v[d] = rotate8(_mm_xor_si128(v[d], v[a]));
    v[c] = _mm_add_epi32(v[c], v[d]);
    v[b] = rotate7(_mm_xor_si128(v[b], v[c]));
}

/// One compression in every lane, truncated to the eight chaining-value
/// words.
#[inline]
#[target_feature(enable = "sse2")]
fn compress4(
    cv: &[__m128i; 8],
    m: &[__m128i; 16],
    counter: [__m128i; 2],
    flags: u32,
) -> [__m128i; 8] {
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        splat(IV[0]),
        splat(IV[1]),
        splat(IV[2]),
        splat(IV[3]),
        counter[0],
        counter[1],
        splat(BLOCK_LEN as u32),
        splat(flags),
    ];
    // The seven rounds, unrolled so that every message index is a constant
    // and the permutation is a renaming of registers.
    macro_rules! round {
        ($round:expr) => {{
            const S: [usize; 16] = SCHEDULE[$round];
            // Columns, then diagonals.
            g(&mut v, 0, 4, 8, 12, m[S[0]], m[S[1]]);
            g(&mut v, 1, 5, 9, 13, m[S[2]], m[S[3]]);
            g(&mut v, 2, 6, 10, 14, m[S[4]], m[S[5]]);
            g(&mut v, 3, 7, 11, 15, m[S[6]], m[S[7]]);
            g(&mut v, 0, 5, 10, 15, m[S[8]], m[S[9]]);
            g(&mut v, 1, 6, 11, 12, m[S[10]], m[S[11]]);
            g(&mut v, 2, 7, 8, 13, m[S[12]], m[S[13]]);
            g(&mut v, 3, 4, 9, 14, m[S[14]], m[S[15]]);
        }};
    }
    round!(0);
    round!(1);
    round!(2);
    round!(3);
    round!(4);
    round!(5);
    round!(6);
    let mut out = [_mm_setzero_si128(); 8];
    for (i, word) in out.iter_mut().enumerate() {
        *word = _mm_xor_si128(v[i], v[i + 8]);
    }
    out
}

/// The four lanes of `x`, lane 0 first.
#[inline]
#[target_feature(enable = "sse2")]
fn lanes(x: __m128i) -> [u32; 4] {
    [
        _mm_cvtsi128_si32(x) as u32,
        _mm_cvtsi128_si32(_mm_shuffle_epi32::<1>(x)) as u32,
        _mm_cvtsi128_si32(_mm_shuffle_epi32::<2>(x)) as u32,
        _mm_cvtsi128_si32(_mm_shuffle_epi32::<3>(x)) as u32,
    ]
}

#[target_feature(enable = "sse2")]
fn hash4(group: &[u8; GROUP_LEN], counter: u64) -> [[u32; 8]; 4] {
    let counters: [u64; 4] = std::array::from_fn(|lane| counter + lane as u64);
    let counter = [
        vector(counters.map(|c| c as u32)),
        vector(counters.map(|c| (c >> 32) as u32)),
    ];
    let chunks: [&[u8; CHUNK_LEN]; LANES] = std::array::from_fn(|lane| {
        group[lane * CHUNK_LEN..(lane + 1) * CHUNK_LEN]
            .try_into()
            .expect("one chunk")
    });
    let mut cv = IV.map(|word| splat(word));
    for block in 0..CHUNK_LEN / BLOCK_LEN {
        let mut m = [_mm_setzero_si128(); 16];
        for quad in 0..4 {
            let start = block * BLOCK_LEN + quad * 16;
            let rows = chunks.each_ref().map(|chunk| {
                let bytes: &[u8; 16] = chunk[start..start + 16].try_into().expect("16 bytes");
                load(bytes)
            });
            m[4 * quad..4 * quad + 4].copy_from_slice(&transpose(rows));
        }
        let mut flags = 0;
        if block == 0 {
            flags |= CHUNK_START;
        }
        if block == CHUNK_LEN / BLOCK_LEN - 1 {
            flags |= CHUNK_END;
        }
        cv = compress4(&cv, &m, counter, flags);
    }
    let mut out = [[0; 8]; 4];
    for (word, vector) in cv.into_iter().enumerate() {
        for (lane, value) in lanes(vector).into_iter().enumerate() {
            out[lane][word] = value;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::Sse2;
    use crate::blake3::back_end_tests::{check_lanes_are_independent, check_random_groups};

    /// SSE2 is part of the x86-64 baseline, so the tests cannot pass
    /// vacuously.
    fn detect() -> Sse2 {
        Sse2::detect().expect("SSE2 is part of the x86-64 baseline")
    }

    #[test]
    fn four_chunks_match_the_portable_chaining_values() {
        let sse2 = detect();
        check_random_groups(|group, counter| sse2.blake3_chunks4(group, counter));
    }

    #[test]
    fn every_lane_sees_only_its_own_chunk() {
        let sse2 = detect();
        check_lanes_are_independent(|group, counter| sse2.blake3_chunks4(group, counter));
    }
}
