//! SM3 as specified in GB/T 32905-2016 (also ISO/IEC 10118-3:2018 and the
//! Internet-Draft draft-sca-cfrg-sm3-02). See the implementation guide at
//! repository path `docs/sm3.md`.

use crate::UpdateError;

const BLOCK_LEN: usize = 64;

/// The initial value IV, draft-sca-cfrg-sm3-02 section 4.1.
const IV: [u32; 8] = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
];

/// The constant T_j for rounds 0 to 15, section 4.2.
const T_LOW: u32 = 0x79cc4519;
/// The constant T_j for rounds 16 to 63, section 4.2.
const T_HIGH: u32 = 0x7a879d8a;

pub(crate) struct Sm3 {
    state: [u32; 8],
    pending: [u8; BLOCK_LEN],
    pending_len: usize,
    bit_len: u64,
}

impl Sm3 {
    pub(crate) fn new() -> Self {
        Self {
            state: IV,
            pending: [0; BLOCK_LEN],
            pending_len: 0,
            bit_len: 0,
        }
    }

    /// Adds `input`. The message length is limited to `u64::MAX` bits (the
    /// standard requires l < 2^64); past it the state is left unchanged.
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

    /// Pads as section 5.2 describes (a 1 bit, zeros, and the bit length as a
    /// 64-bit big-endian integer) and returns the 256-bit hash value.
    pub(crate) fn finalize(mut self) -> [u8; 32] {
        self.pending[self.pending_len] = 0x80;
        self.pending[self.pending_len + 1..].fill(0);
        if self.pending_len >= BLOCK_LEN - 8 {
            compress(&mut self.state, &self.pending);
            self.pending.fill(0);
        }
        self.pending[BLOCK_LEN - 8..].copy_from_slice(&self.bit_len.to_be_bytes());
        compress(&mut self.state, &self.pending);
        let mut out = [0; 32];
        for (bytes, word) in out.chunks_exact_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// P_0, section 4.4.
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

/// P_1, section 4.4.
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

/// The message expansion ME (section 5.3.2) and the compression function CF
/// (section 5.3.3). The new chaining value is the working registers XORed
/// with the old one, not added to it.
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
    let mut w = [0u32; 68];
    for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().unwrap());
    }
    for j in 16..68 {
        w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
            ^ w[j - 13].rotate_left(7)
            ^ w[j - 6];
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for j in 0..64 {
        let (t, ff, gg) = if j < 16 {
            (T_LOW, a ^ b ^ c, e ^ f ^ g)
        } else {
            (T_HIGH, (a & b) | (a & c) | (b & c), (e & f) | (!e & g))
        };
        let a12 = a.rotate_left(12);
        // `rotate_left` takes the amount modulo 32, which is the standard's
        // `T_j <<< (j mod 32)`.
        let ss1 = a12
            .wrapping_add(e)
            .wrapping_add(t.rotate_left(j as u32))
            .rotate_left(7);
        let ss2 = ss1 ^ a12;
        let tt1 = ff
            .wrapping_add(d)
            .wrapping_add(ss2)
            .wrapping_add(w[j] ^ w[j + 4]);
        let tt2 = gg.wrapping_add(h).wrapping_add(ss1).wrapping_add(w[j]);
        d = c;
        c = b.rotate_left(9);
        b = a;
        a = tt1;
        h = g;
        g = f.rotate_left(19);
        f = e;
        e = p0(tt2);
    }
    for (state_word, working_word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *state_word ^= working_word;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_unrepresentable_length_without_updating_state() {
        let mut sm3 = Sm3::new();
        sm3.bit_len = u64::MAX - 15;
        assert_eq!(sm3.update(b"a"), Ok(()));
        assert_eq!(sm3.bit_len, u64::MAX - 7);
        assert_eq!(sm3.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(sm3.bit_len, u64::MAX - 7);
        assert_eq!(sm3.pending_len, 1);
        assert_eq!(&sm3.pending[..2], &[b'a', 0]);
        assert_eq!(sm3.state, IV);
    }

    /// The hash value of "abc", the first example of draft-sca-cfrg-sm3-02
    /// Appendix A (and of GB/T 32905-2016), checked on the module itself.
    #[test]
    fn abc_matches_the_worked_example() {
        let mut sm3 = Sm3::new();
        sm3.update(b"abc").unwrap();
        assert_eq!(
            sm3.finalize(),
            [
                0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9, 0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10,
                0xe4, 0xe2, 0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2, 0x29, 0x7d, 0xa0, 0x2b,
                0x8f, 0x4b, 0xa8, 0xe0,
            ]
        );
    }
}
