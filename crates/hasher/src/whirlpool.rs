//! Whirlpool as specified by P. S. L. M. Barreto and V. Rijmen, "The
//! WHIRLPOOL Hashing Function" (revised May 2003), the final version adopted
//! in ISO/IEC 10118-3:2004. See the implementation guide at repository path
//! `docs/whirlpool.md`.

use crate::UpdateError;

const BLOCK_LEN: usize = 64;

/// The number of rounds of the W block cipher.
const ROUNDS: usize = 10;

/// The length field of the padding is 256 bits, the last 32 bytes of the
/// final block.
const LENGTH_FIELD: usize = 32;

/// The exponential mini-box `E` of section 3.2.1 (Fig. 2 of the
/// specification), on 4-bit values.
const E: [u8; 16] = [
    0x1, 0xb, 0x9, 0xc, 0xd, 0x6, 0xf, 0x3, 0xe, 0x8, 0x7, 0x4, 0xa, 0x2, 0x5, 0x0,
];

/// The inverse mini-box `E^-1`.
const E_INV: [u8; 16] = [
    0xf, 0x0, 0xd, 0x7, 0xb, 0xe, 0x5, 0xa, 0x9, 0x2, 0xc, 0x1, 0x3, 0x4, 0x8, 0x6,
];

/// The pseudo-randomly generated mini-box `R`.
const R: [u8; 16] = [
    0x7, 0xc, 0xb, 0xd, 0xe, 0x4, 0x9, 0xf, 0x6, 0x3, 0x8, 0xa, 0x2, 0x5, 0x1, 0x0,
];

/// The first row of the circulant MDS matrix `cir(1, 1, 4, 1, 8, 5, 2, 9)` of
/// the diffusion layer theta.
const MDS_ROW: [u8; 8] = [1, 1, 4, 1, 8, 5, 2, 9];

/// The S-box of the nonlinear layer gamma, built from the mini-boxes: the
/// high nibble goes through `E` and the low nibble through `E^-1`, their XOR
/// through `R`, and that value is XORed back into both before a second `E`
/// on the high side and `E^-1` on the low side.
const fn sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut u = 0;
    while u < 256 {
        let high = E[u >> 4];
        let low = E_INV[u & 0xf];
        let r = R[(high ^ low) as usize];
        table[u] = (E[(high ^ r) as usize] << 4) | E_INV[(low ^ r) as usize];
        u += 1;
    }
    table
}

/// Multiplication in GF(2^8) with the reduction polynomial
/// `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    product
}

/// `C0[x]`: the row `S[x] · cir(1, 1, 4, 1, 8, 5, 2, 9)` packed big-endian
/// into a `u64`, the contribution of a byte in column 0 to a row of the
/// state after gamma, pi and theta. Column `j` contributes `C0` rotated
/// right by `8 j` bits.
const fn circulant(sbox: &[u8; 256]) -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut x = 0;
    while x < 256 {
        let mut row = 0u64;
        let mut j = 0;
        while j < 8 {
            row = (row << 8) | gf_mul(sbox[x], MDS_ROW[j]) as u64;
            j += 1;
        }
        table[x] = row;
        x += 1;
    }
    table
}

/// The round constants `c^r` for `r = 1..=10`: row 0 holds the S-box entries
/// `8 (r - 1)` to `8 (r - 1) + 7` and the other rows are zero, so only the
/// first word is stored.
const fn round_constants(sbox: &[u8; 256]) -> [u64; ROUNDS] {
    let mut constants = [0u64; ROUNDS];
    let mut r = 0;
    while r < ROUNDS {
        let mut word = 0u64;
        let mut j = 0;
        while j < 8 {
            word = (word << 8) | sbox[8 * r + j] as u64;
            j += 1;
        }
        constants[r] = word;
        r += 1;
    }
    constants
}

const SBOX: [u8; 256] = sbox();
static C0: [u64; 256] = circulant(&SBOX);
const RC: [u64; ROUNDS] = round_constants(&SBOX);

pub(crate) struct Whirlpool {
    state: [u64; 8],
    pending: [u8; BLOCK_LEN],
    pending_len: usize,
    bit_len: u128,
}

impl Whirlpool {
    pub(crate) fn new() -> Self {
        Self {
            state: [0; 8],
            pending: [0; BLOCK_LEN],
            pending_len: 0,
            bit_len: 0,
        }
    }

    /// Adds `input`. The bit length is kept in a `u128`, the low half of the
    /// 256-bit length field, as `sha512.rs` keeps its 128-bit field; past
    /// `u128::MAX` bits the state is left unchanged.
    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = (input.len() as u128)
            .checked_mul(8)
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

    /// Pads as section 3.1 of the specification describes (a 1 bit, zeros
    /// up to 256 bits modulo 512, and the bit length as a 256-bit big-endian
    /// integer) and returns the eight state words big-endian.
    pub(crate) fn finalize(mut self) -> [u8; 64] {
        self.pending[self.pending_len] = 0x80;
        self.pending[self.pending_len + 1..].fill(0);
        if self.pending_len >= BLOCK_LEN - LENGTH_FIELD {
            compress(&mut self.state, &self.pending);
            self.pending.fill(0);
        }
        // The high 128 bits of the length field stay zero.
        self.pending[BLOCK_LEN - 16..].copy_from_slice(&self.bit_len.to_be_bytes());
        compress(&mut self.state, &self.pending);
        let mut out = [0; 64];
        for (bytes, word) in out.chunks_exact_mut(8).zip(self.state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// One round `rho[k] = sigma[k] ∘ theta ∘ pi ∘ gamma` on the state as eight
/// big-endian row words: output row `i` takes column `j` from input row
/// `i - j` (pi), through the S-box (gamma) and the circulant matrix
/// (theta), from the table `C0` rotated by column; the round key is then
/// XORed in (sigma).
#[inline(always)]
fn round(input: &[u64; 8], key: &[u64; 8]) -> [u64; 8] {
    let mut output = *key;
    for (i, row) in output.iter_mut().enumerate() {
        for j in 0..8 {
            let byte = (input[(i + 8 - j) % 8] >> (56 - 8 * j)) as u8;
            *row ^= C0[byte as usize].rotate_right(8 * j as u32);
        }
    }
    output
}

/// The Miyaguchi–Preneel compression `H' = W[H](m) xor H xor m` of section
/// 3.4, with the W block cipher of section 3.3: ten rounds, the key schedule
/// `K^r = rho[c^r](K^(r - 1))` from `K^0 = H`, and the initial key addition.
fn compress(state: &mut [u64; 8], block: &[u8; BLOCK_LEN]) {
    let mut message = [0u64; 8];
    for (word, bytes) in message.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_be_bytes(bytes.try_into().unwrap());
    }
    let mut key = *state;
    let mut cipher = [0u64; 8];
    for i in 0..8 {
        cipher[i] = message[i] ^ key[i];
    }
    for constant in RC {
        let mut round_key = [0u64; 8];
        round_key[0] = constant;
        key = round(&key, &round_key);
        cipher = round(&cipher, &key);
    }
    for i in 0..8 {
        state[i] ^= cipher[i] ^ message[i];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_matches_the_published_table() {
        // The first row and the last entries of the S-box table of the
        // specification (the reference implementation's `sbox` string).
        assert_eq!(
            &SBOX[..16],
            &[
                0x18, 0x23, 0xc6, 0xe8, 0x87, 0xb8, 0x01, 0x4f, 0x36, 0xa6, 0xd2, 0xf5, 0x79, 0x6f,
                0x91, 0x52
            ]
        );
        assert_eq!(
            &SBOX[248..],
            &[0xcc, 0x42, 0x98, 0xa4, 0x28, 0x5c, 0xf8, 0x86]
        );
        // It is a permutation.
        let mut seen = [false; 256];
        for &value in &SBOX {
            assert!(!seen[value as usize], "{value:#04x} repeats");
            seen[value as usize] = true;
        }
    }

    #[test]
    fn mini_boxes_are_permutations_and_e_inverts() {
        for u in 0..16 {
            assert_eq!(E_INV[E[u] as usize] as usize, u);
        }
        let mut sorted = R;
        sorted.sort_unstable();
        assert_eq!(sorted, core::array::from_fn(|i| i as u8));
    }

    #[test]
    fn circulant_table_matches_the_reference_entries() {
        // C0[0], C0[1] and C0[255] of the reference implementation.
        assert_eq!(C0[0], 0x18186018c07830d8);
        assert_eq!(C0[1], 0x23238c2305af4626);
        assert_eq!(C0[255], 0x8686228644a411c2);
    }

    #[test]
    fn round_constants_are_rows_of_the_sbox() {
        assert_eq!(RC[0], 0x1823c6e887b8014f);
        assert_eq!(RC[9], 0xca2dbf07ad5a8333);
    }

    #[test]
    fn rejects_an_unrepresentable_length_without_updating_state() {
        let mut state = Whirlpool::new();
        state.bit_len = u128::MAX - 15;
        assert_eq!(state.update(b"a"), Ok(()));
        assert_eq!(state.bit_len, u128::MAX - 7);
        assert_eq!(state.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(state.bit_len, u128::MAX - 7);
        assert_eq!(state.pending_len, 1);
        assert_eq!(&state.pending[..2], &[b'a', 0]);
        assert_eq!(state.state, [0; 8]);
    }
}
