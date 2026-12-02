//! MD4 as specified in RFC 1320. See the implementation guide at repository
//! path `docs/md4.md`.

use crate::UpdateError;

const BLOCK_LEN: usize = 64;

/// The initial chaining value A, B, C, D of RFC 1320 section 3.3, the words
/// `01 23 45 67`, `89 ab cd ef`, `fe dc ba 98`, `76 54 32 10` read little-endian.
const IV: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

/// The round 2 constant, the integer part of 2^30 times the square root of 2.
const K2: u32 = 0x5a827999;
/// The round 3 constant, the integer part of 2^30 times the square root of 3.
const K3: u32 = 0x6ed9eba1;

/// The rotation amounts of the four steps of each group, by round.
const ROTATIONS: [[u32; 4]; 3] = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];

/// The message word used in each of the 16 steps of rounds 2 and 3; round 1
/// uses the words in order.
const ROUND2_WORDS: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
const ROUND3_WORDS: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

pub(crate) struct Md4 {
    state: [u32; 4],
    pending: [u8; BLOCK_LEN],
    pending_len: usize,
    bit_len: u64,
}

impl Md4 {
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

    /// Pads as RFC 1320 sections 3.1 and 3.2 describe (a 1 bit, zeros, and
    /// the bit length as a 64-bit little-endian integer) and returns the four
    /// state words little-endian.
    pub(crate) fn finalize(mut self) -> [u8; 16] {
        self.pending[self.pending_len] = 0x80;
        self.pending[self.pending_len + 1..].fill(0);
        if self.pending_len >= BLOCK_LEN - 8 {
            compress(&mut self.state, &self.pending);
            self.pending.fill(0);
        }
        self.pending[BLOCK_LEN - 8..].copy_from_slice(&self.bit_len.to_le_bytes());
        compress(&mut self.state, &self.pending);
        let mut out = [0; 16];
        for (bytes, word) in out.chunks_exact_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// The compression function of RFC 1320 section 3.4: three rounds of 16
/// steps `a = (a + g(b, c, d) + X[k] + K) <<< s` over 16 little-endian words,
/// with `F(x, y, z) = xy v not(x) z`, `G(x, y, z) = xy v xz v yz` and
/// `H(x, y, z) = x xor y xor z`, then the old chaining value is added.
fn compress(state: &mut [u32; 4], block: &[u8; BLOCK_LEN]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().unwrap());
    }
    let mut v = *state;
    for j in 0..48 {
        let round = j / 16;
        let i = j % 16;
        let [a, b, c, d] = v;
        let (g, k, word) = match round {
            0 => ((b & c) | (!b & d), 0, i),
            1 => ((b & c) | (b & d) | (c & d), K2, ROUND2_WORDS[i]),
            _ => (b ^ c ^ d, K3, ROUND3_WORDS[i]),
        };
        let next = a
            .wrapping_add(g)
            .wrapping_add(x[word])
            .wrapping_add(k)
            .rotate_left(ROTATIONS[round][i % 4]);
        // The RFC's steps rotate through [abcd], [dabc], [cdab], [bcda]:
        // the next step updates the old `d` with the new value in `b`'s place.
        v = [d, next, b, c];
    }
    for (h, w) in state.iter_mut().zip(v) {
        *h = h.wrapping_add(w);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_orders_of_rounds_two_and_three_are_permutations() {
        for (name, words) in [("round 2", &ROUND2_WORDS), ("round 3", &ROUND3_WORDS)] {
            let mut sorted = words.to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..16).collect::<Vec<_>>(), "{name}");
        }
        // Round 2 reads the words column by column of the 4 x 4 matrix,
        // round 3 in the bit-reversed order of their index.
        for i in 0..16 {
            assert_eq!(ROUND2_WORDS[i], 4 * (i % 4) + i / 4);
            assert_eq!(
                ROUND3_WORDS[i],
                (i.reverse_bits() >> (usize::BITS - 4)) & 15
            );
        }
    }

    #[test]
    fn constants_are_the_published_ones() {
        assert_eq!(IV, [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
        assert_eq!(K2, (2f64.sqrt() * 1_073_741_824.0) as u32);
        assert_eq!(K3, (3f64.sqrt() * 1_073_741_824.0) as u32);
    }

    #[test]
    fn rejects_an_unrepresentable_length_without_updating_state() {
        let mut state = Md4::new();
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
