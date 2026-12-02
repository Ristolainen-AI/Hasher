//! BLAKE3 with NEON: four whole chunks compressed side by side.
//!
//! Written from "BLAKE3: one function, fast everywhere" (O'Connor, Aumasson,
//! Neves and Wilcox-O'Hearn): the compression function of section 2.2, the
//! chunk chaining of section 2.4, and the SIMD arrangement of section 5.3,
//! which puts one input per vector lane rather than vectorising within a
//! single compression. The sixteen state words of a compression are sixteen
//! 128-bit vectors, lane `i` holding the state of chunk `i` of the group, so
//! every vector operation advances all four chunks at once and the message
//! permutation is only a renaming of vectors. Each lane has its own chunk
//! counter; the block length (always 64 inside a whole chunk) and the flags
//! (CHUNK_START on the first block, CHUNK_END on the last) are the same in
//! every lane.
//!
//! The message words reach the lanes through a 4 x 4 transpose: sixteen bytes
//! of one chunk are four consecutive words, one vector per chunk, and the
//! transpose turns four such vectors into four vectors of one word index
//! each. The bytes enter as values (`u128::from_le_bytes`), so the only
//! `unsafe` is the call into the `#[target_feature]` function. Parent nodes
//! stay with the portable code in `blake3.rs`: they are one compression in
//! sixteen, and the caller merges the four chaining values with its own
//! stack.

use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vcombine_u64, vcreate_u64, vdupq_n_u32, veorq_u32, vgetq_lane_u32,
    vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u16_u32,
    vreinterpretq_u32_u8, vreinterpretq_u32_u16, vreinterpretq_u32_u64, vreinterpretq_u64_u32,
    vrev32q_u16, vshlq_n_u32, vsriq_n_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
};

use super::Neon;
use crate::blake3::{BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START, GROUP_LEN, IV, LANES, SCHEDULE};

impl Neon {
    /// The non-root chaining values of the four whole chunks in `group`
    /// (`GROUP_LEN` bytes), with chunk counters `counter` to `counter + 3`.
    pub(crate) fn blake3_chunks4(self, group: &[u8; GROUP_LEN], counter: u64) -> [[u32; 8]; 4] {
        // SAFETY: `hash4` needs the `neon` target feature. `self` is a
        // `Neon`, which only `Neon::detect` constructs, and only after
        // `is_aarch64_feature_detected!("neon")` returned true on this CPU
        // (NEON, FEAT_AdvSIMD, is also part of the AArch64 baseline). The
        // function's body is safe code.
        unsafe { hash4(group, counter) }
    }
}

/// A vector of four words, `words[0]` in lane 0.
#[inline]
#[target_feature(enable = "neon")]
fn vector(words: [u32; 4]) -> uint32x4_t {
    let low = u64::from(words[0]) | u64::from(words[1]) << 32;
    let high = u64::from(words[2]) | u64::from(words[3]) << 32;
    vreinterpretq_u32_u64(vcombine_u64(vcreate_u64(low), vcreate_u64(high)))
}

/// Sixteen bytes as four little-endian words, the first in lane 0.
#[inline]
#[target_feature(enable = "neon")]
fn load(bytes: &[u8; 16]) -> uint32x4_t {
    let (low, high) = bytes.split_at(8);
    let low = u64::from_le_bytes(low.try_into().expect("8 bytes"));
    let high = u64::from_le_bytes(high.try_into().expect("8 bytes"));
    vreinterpretq_u32_u64(vcombine_u64(vcreate_u64(low), vcreate_u64(high)))
}

/// The 4 x 4 transpose: lane `j` of output `i` is lane `i` of input `j`.
#[inline]
#[target_feature(enable = "neon")]
fn transpose(rows: [uint32x4_t; 4]) -> [uint32x4_t; 4] {
    let t0 = vreinterpretq_u64_u32(vtrn1q_u32(rows[0], rows[1]));
    let t1 = vreinterpretq_u64_u32(vtrn2q_u32(rows[0], rows[1]));
    let t2 = vreinterpretq_u64_u32(vtrn1q_u32(rows[2], rows[3]));
    let t3 = vreinterpretq_u64_u32(vtrn2q_u32(rows[2], rows[3]));
    [
        vreinterpretq_u32_u64(vtrn1q_u64(t0, t2)),
        vreinterpretq_u32_u64(vtrn1q_u64(t1, t3)),
        vreinterpretq_u32_u64(vtrn2q_u64(t0, t2)),
        vreinterpretq_u32_u64(vtrn2q_u64(t1, t3)),
    ]
}

#[inline]
#[target_feature(enable = "neon")]
fn rotate16(x: uint32x4_t) -> uint32x4_t {
    vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)))
}

#[inline]
#[target_feature(enable = "neon")]
fn rotate12(x: uint32x4_t) -> uint32x4_t {
    vsriq_n_u32::<12>(vshlq_n_u32::<20>(x), x)
}

#[inline]
#[target_feature(enable = "neon")]
fn rotate8(x: uint32x4_t) -> uint32x4_t {
    // Byte `i` of each rotated word is byte `i + 1` of the word, wrapping.
    let index = vreinterpretq_u8_u64(vcombine_u64(
        vcreate_u64(0x0407_0605_0003_0201),
        vcreate_u64(0x0c0f_0e0d_080b_0a09),
    ));
    vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), index))
}

#[inline]
#[target_feature(enable = "neon")]
fn rotate7(x: uint32x4_t) -> uint32x4_t {
    vsriq_n_u32::<7>(vshlq_n_u32::<25>(x), x)
}

/// The quarter-round G (section 2.2) in every lane.
#[inline]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
fn g(
    v: &mut [uint32x4_t; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    x: uint32x4_t,
    y: uint32x4_t,
) {
    v[a] = vaddq_u32(vaddq_u32(v[a], v[b]), x);
    v[d] = rotate16(veorq_u32(v[d], v[a]));
    v[c] = vaddq_u32(v[c], v[d]);
    v[b] = rotate12(veorq_u32(v[b], v[c]));
    v[a] = vaddq_u32(vaddq_u32(v[a], v[b]), y);
    v[d] = rotate8(veorq_u32(v[d], v[a]));
    v[c] = vaddq_u32(v[c], v[d]);
    v[b] = rotate7(veorq_u32(v[b], v[c]));
}

/// One compression in every lane, truncated to the eight chaining-value
/// words.
#[inline]
#[target_feature(enable = "neon")]
fn compress4(
    cv: &[uint32x4_t; 8],
    m: &[uint32x4_t; 16],
    counter: [uint32x4_t; 2],
    flags: u32,
) -> [uint32x4_t; 8] {
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        vdupq_n_u32(IV[0]),
        vdupq_n_u32(IV[1]),
        vdupq_n_u32(IV[2]),
        vdupq_n_u32(IV[3]),
        counter[0],
        counter[1],
        vdupq_n_u32(BLOCK_LEN as u32),
        vdupq_n_u32(flags),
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
    let mut out = [vdupq_n_u32(0); 8];
    for (i, word) in out.iter_mut().enumerate() {
        *word = veorq_u32(v[i], v[i + 8]);
    }
    out
}

#[target_feature(enable = "neon")]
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
    let mut cv = IV.map(|word| vdupq_n_u32(word));
    for block in 0..CHUNK_LEN / BLOCK_LEN {
        let mut m = [vdupq_n_u32(0); 16];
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
    for (word, lanes) in cv.into_iter().enumerate() {
        out[0][word] = vgetq_lane_u32::<0>(lanes);
        out[1][word] = vgetq_lane_u32::<1>(lanes);
        out[2][word] = vgetq_lane_u32::<2>(lanes);
        out[3][word] = vgetq_lane_u32::<3>(lanes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::Neon;
    use crate::blake3::back_end_tests::{check_lanes_are_independent, check_random_groups};

    /// NEON, which every AArch64 CPU, Apple silicon included, has.
    fn detect() -> Option<Neon> {
        let neon = Neon::detect();
        if cfg!(target_os = "macos") {
            assert!(neon.is_some(), "Apple silicon has NEON");
        }
        neon
    }

    #[test]
    fn four_chunks_match_the_portable_chaining_values() {
        let Some(neon) = detect() else { return };
        check_random_groups(|group, counter| neon.blake3_chunks4(group, counter));
    }

    #[test]
    fn every_lane_sees_only_its_own_chunk() {
        let Some(neon) = detect() else { return };
        check_lanes_are_independent(|group, counter| neon.blake3_chunks4(group, counter));
    }
}
