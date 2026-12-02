//! BLAKE2s-256 as specified by RFC 7693: unkeyed BLAKE2s with a 32-byte digest.
//! See the implementation guide at repository path `docs/blake2s-256.md`.
//!
//! The block size, `initial_state` and the compression function `compress` are
//! also the core of BLAKE2sp (`blake2sp.rs`); `Blake2s256` is gated on
//! `blake2s-256`.

#[cfg(feature = "blake2s-256")]
use crate::UpdateError;
use crate::blake2::SIGMA;
// RFC 7693 section 2.6: the IV is the SHA-256 initial hash value.
use crate::iv32::IV;

/// Block size in bytes, "bb" in RFC 7693 section 2.1.
pub(crate) const BLOCK: usize = 64;
/// Rounds in the compression function F, "r" in RFC 7693 section 2.1.
const ROUNDS: usize = 10;
/// Digest length in bytes, "nn" in RFC 7693 section 2.5.
#[cfg(feature = "blake2s-256")]
const DIGEST_LEN: u8 = 32;
/// RFC 7693 section 2.5: the parameter block of unkeyed BLAKE2s, whose only
/// nonzero word is p[0] = 0x0101kknn with key length kk = 0 and digest length
/// nn = `DIGEST_LEN`.
#[cfg(feature = "blake2s-256")]
const PARAMETER: [u32; 8] = [0x0101_0000 | DIGEST_LEN as u32, 0, 0, 0, 0, 0, 0, 0];

#[cfg(feature = "blake2s-256")]
pub(crate) struct Blake2s256 {
    state: [u32; 8],
    buf: [u8; BLOCK],
    /// Bytes held in `buf`, 0 to `BLOCK`. A full block stays buffered until more
    /// input arrives, because the last block is compressed with the final flag.
    used: usize,
    /// Total input length in bytes; RFC 7693 allows up to 2^64 - 1.
    len: u64,
}

#[cfg(feature = "blake2s-256")]
impl Blake2s256 {
    pub(crate) fn new() -> Self {
        Self {
            state: initial_state(PARAMETER),
            buf: [0; BLOCK],
            used: 0,
            len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(input.len()).map_err(|_| UpdateError::InputTooLong)?;
        let len = self
            .len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;
        // Bytes compressed so far; each compression advances it by one block.
        let mut counter = self.len - self.used as u64;
        self.len = len;

        while !input.is_empty() {
            if self.used == BLOCK {
                counter += BLOCK as u64;
                compress(&mut self.state, &self.buf, counter, false, false);
                self.used = 0;
            }
            if self.used == 0 && input.len() > BLOCK {
                let (block, rest) = input.split_first_chunk::<BLOCK>().expect("one block");
                counter += BLOCK as u64;
                compress(&mut self.state, block, counter, false, false);
                input = rest;
                continue;
            }
            let take = input.len().min(BLOCK - self.used);
            self.buf[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            input = &input[take..];
        }
        Ok(())
    }

    /// RFC 7693 section 3.3: the last block, zero-padded, is compressed with the
    /// final flag and the total length as its counter. The empty message is one
    /// all-zero block with counter 0.
    pub(crate) fn finalize(mut self) -> [u8; 32] {
        self.buf[self.used..].fill(0);
        compress(&mut self.state, &self.buf, self.len, true, false);
        let mut out = [0; 32];
        for (bytes, word) in out.chunks_exact_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// RFC 7693 sections 2.5 and 3.3 and the BLAKE2 paper section 2.5: h = IV
/// XORed with the eight little-endian words of the 32-byte parameter block.
pub(crate) fn initial_state(parameter: [u32; 8]) -> [u32; 8] {
    let mut state = IV;
    for (word, parameter) in state.iter_mut().zip(parameter) {
        *word ^= parameter;
    }
    state
}

/// Compression function F, RFC 7693 section 3.2. `counter` is the offset t, the
/// number of input bytes up to and including this block; its low and high words
/// are t0 and t1. `last` sets the final-block flag f0, and `last_node` the
/// last-node flag f1 of tree hashing (BLAKE2 paper section 2.3), which only
/// BLAKE2sp sets; RFC 7693 always leaves f1 zero.
pub(crate) fn compress(
    state: &mut [u32; 8],
    block: &[u8; BLOCK],
    counter: u64,
    last: bool,
    last_node: bool,
) {
    let mut m = [0u32; 16];
    for (word, bytes) in m.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().expect("one BLAKE2s word"));
    }

    let mut v = [0u32; 16];
    v[..8].copy_from_slice(state);
    v[8..].copy_from_slice(&IV);
    v[12] ^= counter as u32;
    v[13] ^= (counter >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    if last_node {
        v[15] = !v[15];
    }

    for s in SIGMA.iter().take(ROUNDS) {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for (i, word) in state.iter_mut().enumerate() {
        *word ^= v[i] ^ v[i + 8];
    }
}

/// Mixing function G, RFC 7693 section 3.1, with (R1, R2, R3, R4) = (16, 12, 8, 7).
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

#[cfg(all(test, feature = "blake2s-256"))]
mod tests {
    use super::*;

    #[test]
    fn initial_state_folds_the_parameter_word_into_h0() {
        let state = initial_state(PARAMETER);
        assert_eq!(state[0], 0x6a09_e667 ^ 0x0101_0020);
        assert_eq!(state[1..], IV[1..]);
    }

    /// A full final block is not compressed early: one block of input leaves the
    /// state untouched until `finalize`, which compresses it with the final flag.
    #[test]
    fn holds_back_a_full_block_until_more_input_arrives() {
        let mut blake = Blake2s256::new();
        assert_eq!(blake.update(&[0x5a; BLOCK]), Ok(()));
        assert_eq!(blake.used, BLOCK);
        assert_eq!(blake.state, initial_state(PARAMETER));
        assert_eq!(blake.update(b"x"), Ok(()));
        assert_eq!(blake.used, 1);
        assert_ne!(blake.state, initial_state(PARAMETER));
    }

    #[test]
    fn rejects_an_overflowing_length_without_updating_state() {
        let mut blake = Blake2s256::new();
        blake.len = u64::MAX - BLOCK as u64;
        assert_eq!(blake.update(&[0xab; BLOCK]), Ok(()));
        assert_eq!(blake.len, u64::MAX);
        assert_eq!(blake.used, BLOCK);
        // The full block is still buffered: it is compressed only when more input follows.
        assert_eq!(blake.state, initial_state(PARAMETER));
        let state = blake.state;
        assert_eq!(blake.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(blake.len, u64::MAX);
        assert_eq!(blake.state, state);
        assert_eq!(blake.used, BLOCK);
        assert_eq!(blake.buf, [0xab; BLOCK]);
        assert_eq!(blake.update(&[]), Ok(()));
        assert_eq!(blake.state, state);
    }
}
