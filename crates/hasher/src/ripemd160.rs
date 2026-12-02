//! RIPEMD-160 as specified by H. Dobbertin, A. Bosselaers and B. Preneel,
//! "RIPEMD-160: A Strengthened Version of RIPEMD" (1996), also in ISO/IEC
//! 10118-3. See the implementation guide at repository path
//! `docs/ripemd160.md`.

use crate::UpdateError;

const BLOCK_LEN: usize = 64;

/// The initial chaining value h0..h4, the MD4 and MD5 words and `c3d2e1f0`.
const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

/// The message word used in each of the 80 steps of the left line, `r(j)`.
const LEFT_WORDS: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, //
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, //
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, //
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, //
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13, //
];

/// The message word used in each of the 80 steps of the right line, `r'(j)`.
const RIGHT_WORDS: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, //
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, //
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, //
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, //
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11, //
];

/// The left rotation amount of each step of the left line, `s(j)`.
const LEFT_ROTATIONS: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, //
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, //
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, //
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, //
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6, //
];

/// The left rotation amount of each step of the right line, `s'(j)`.
const RIGHT_ROTATIONS: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, //
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, //
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, //
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, //
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11, //
];

/// The additive constant of each round of the left line, `K(j)`: 0 and the
/// integer parts of 2^30 times the square roots of 2, 3, 5 and 7.
const LEFT_CONSTANTS: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];

/// The additive constant of each round of the right line, `K'(j)`: the
/// integer parts of 2^30 times the cube roots of 2, 3, 5 and 7, and 0.
const RIGHT_CONSTANTS: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

pub(crate) struct Ripemd160 {
    state: [u32; 5],
    pending: [u8; BLOCK_LEN],
    pending_len: usize,
    bit_len: u64,
}

impl Ripemd160 {
    pub(crate) fn new() -> Self {
        Self {
            state: IV,
            pending: [0; BLOCK_LEN],
            pending_len: 0,
            bit_len: 0,
        }
    }

    /// Adds `input`. The bit length is kept in a `u64`, the 64-bit length
    /// field of the padding; past `u64::MAX` bits the state is left unchanged.
    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(input.len())
            .ok()
            .and_then(|len| len.checked_mul(8))
            .ok_or(UpdateError::InputTooLong)?;
        self.bit_len = self
            .bit_len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;
        if self.pending_len > 0 {
            let take = input.len().min(BLOCK_LEN - self.pending_len);
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&input[..take]);
            self.pending_len += take;
            input = &input[take..];
            if self.pending_len < BLOCK_LEN {
                return Ok(());
            }
            compress(&mut self.state, &self.pending);
            self.pending_len = 0;
        }
        let mut blocks = input.chunks_exact(BLOCK_LEN);
        for block in &mut blocks {
            compress(&mut self.state, block.try_into().unwrap());
        }
        let tail = blocks.remainder();
        self.pending[..tail.len()].copy_from_slice(tail);
        self.pending_len = tail.len();
        Ok(())
    }

    /// Pads as MD4 does (a 1 bit, zeros, and the bit length as a 64-bit
    /// little-endian integer) and returns the five state words little-endian.
    pub(crate) fn finalize(mut self) -> [u8; 20] {
        self.pending[self.pending_len] = 0x80;
        self.pending[self.pending_len + 1..].fill(0);
        if self.pending_len >= BLOCK_LEN - 8 {
            compress(&mut self.state, &self.pending);
            self.pending.fill(0);
        }
        self.pending[BLOCK_LEN - 8..].copy_from_slice(&self.bit_len.to_le_bytes());
        compress(&mut self.state, &self.pending);
        let mut out = [0; 20];
        for (bytes, word) in out.chunks_exact_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// The five boolean functions `f(j, x, y, z)`, by round 0 to 4. The left
/// line uses them in the order 0 to 4, the right line in the order 4 to 0.
fn f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

/// One step of either line: `T = rol_s(A + f + X + K) + E`, then
/// `A = E, E = D, D = rol_10(C), C = B, B = T`.
fn step(v: &mut [u32; 5], f: u32, x: u32, k: u32, s: u32) {
    let [a, b, c, d, e] = *v;
    let t = a
        .wrapping_add(f)
        .wrapping_add(x)
        .wrapping_add(k)
        .rotate_left(s)
        .wrapping_add(e);
    *v = [e, t, b, c.rotate_left(10), d];
}

/// The compression function: the two parallel lines of 80 steps over the
/// same 16 little-endian words, then the combination of both lines with the
/// old chaining value.
fn compress(state: &mut [u32; 5], block: &[u8; BLOCK_LEN]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().unwrap());
    }
    let mut left = *state;
    let mut right = *state;
    for j in 0..80 {
        let round = j / 16;
        let [_, b, c, d, _] = left;
        step(
            &mut left,
            f(round, b, c, d),
            x[LEFT_WORDS[j]],
            LEFT_CONSTANTS[round],
            LEFT_ROTATIONS[j],
        );
        let [_, b, c, d, _] = right;
        step(
            &mut right,
            f(4 - round, b, c, d),
            x[RIGHT_WORDS[j]],
            RIGHT_CONSTANTS[round],
            RIGHT_ROTATIONS[j],
        );
    }
    let [h0, h1, h2, h3, h4] = *state;
    let [a, b, c, d, e] = left;
    let [a2, b2, c2, d2, e2] = right;
    *state = [
        h1.wrapping_add(c).wrapping_add(d2),
        h2.wrapping_add(d).wrapping_add(e2),
        h3.wrapping_add(e).wrapping_add(a2),
        h4.wrapping_add(a).wrapping_add(b2),
        h0.wrapping_add(b).wrapping_add(c2),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_round_of_both_word_orders_is_a_permutation() {
        for (name, words) in [("left", &LEFT_WORDS), ("right", &RIGHT_WORDS)] {
            for (round, chunk) in words.chunks_exact(16).enumerate() {
                let mut sorted = chunk.to_vec();
                sorted.sort_unstable();
                assert_eq!(sorted, (0..16).collect::<Vec<_>>(), "{name} round {round}");
            }
        }
    }

    /// The first left round reads the words in order, and each later left
    /// round applies the permutation rho of the paper to the previous one;
    /// the right line starts from pi(i) = 9i + 5 mod 16 and applies rho too.
    #[test]
    fn word_orders_follow_rho_and_pi() {
        let rho = &LEFT_WORDS[16..32];
        for i in 0..16 {
            assert_eq!(LEFT_WORDS[i], i);
            assert_eq!(RIGHT_WORDS[i], (9 * i + 5) % 16);
        }
        for words in [&LEFT_WORDS, &RIGHT_WORDS] {
            for round in 1..5 {
                for i in 0..16 {
                    assert_eq!(
                        words[16 * round + i],
                        rho[words[16 * (round - 1) + i]],
                        "round {round}, step {i}"
                    );
                }
            }
        }
    }

    #[test]
    fn rotation_tables_have_80_entries_from_5_to_15() {
        for (name, rotations) in [("left", &LEFT_ROTATIONS), ("right", &RIGHT_ROTATIONS)] {
            assert_eq!(rotations.len(), 80);
            for (step, &s) in rotations.iter().enumerate() {
                assert!((5..=15).contains(&s), "{name} step {step}: {s}");
            }
        }
    }

    /// The paper gives the rotation amounts as one five-by-sixteen table of
    /// shifts per round and message word, used by both lines: the table read
    /// off the left line must give every rotation of the right line.
    #[test]
    fn rotations_follow_the_shift_table_by_message_word() {
        for round in 0..5 {
            let mut by_word = [0u32; 16];
            for i in 0..16 {
                by_word[LEFT_WORDS[16 * round + i]] = LEFT_ROTATIONS[16 * round + i];
            }
            for i in 0..16 {
                let j = 16 * round + i;
                assert_eq!(by_word[RIGHT_WORDS[j]], RIGHT_ROTATIONS[j], "step {j}");
            }
        }
    }

    #[test]
    fn constants_are_the_published_ones() {
        assert_eq!(
            LEFT_CONSTANTS,
            [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e]
        );
        assert_eq!(
            RIGHT_CONSTANTS,
            [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000]
        );
        assert_eq!(
            IV,
            [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
        );
        // 2^30 times the square and cube roots of 2, 3, 5 and 7, truncated.
        let roots = [2.0f64, 3.0, 5.0, 7.0];
        for (i, &n) in roots.iter().enumerate() {
            assert_eq!(LEFT_CONSTANTS[i + 1], (n.sqrt() * 1_073_741_824.0) as u32);
            assert_eq!(RIGHT_CONSTANTS[i], (n.cbrt() * 1_073_741_824.0) as u32);
        }
    }

    #[test]
    fn rejects_an_unrepresentable_length_without_updating_state() {
        let mut state = Ripemd160::new();
        state.bit_len = u64::MAX - 15;
        assert_eq!(state.update(b"a"), Ok(()));
        assert_eq!(state.bit_len, u64::MAX - 7);
        assert_eq!(state.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(state.bit_len, u64::MAX - 7);
        assert_eq!(state.pending_len, 1);
        assert_eq!(&state.pending[..2], &[b'a', 0]);
        assert_eq!(state.state, IV);
    }
}
