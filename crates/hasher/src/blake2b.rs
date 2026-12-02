//! BLAKE2b-512 as specified by RFC 7693: unkeyed BLAKE2b with a 64-byte digest.
//! See the implementation guide at repository path `docs/blake2b-512.md`.

use crate::UpdateError;
// RFC 7693 section 2.7, shared with BLAKE2s. Rounds 10 and 11 reuse SIGMA[0] and SIGMA[1].
use crate::blake2::SIGMA;
// RFC 7693 section 2.6: the IV is the SHA-512 initial hash value.
use crate::iv64::IV;

/// Block size in bytes, "bb" in RFC 7693 section 2.1.
const BLOCK: usize = 128;
/// Rounds in the compression function F, "r" in RFC 7693 section 2.1.
const ROUNDS: usize = 12;
/// Digest length in bytes, "nn" in RFC 7693 section 2.5.
const DIGEST_LEN: u8 = 64;

pub(crate) struct Blake2b512 {
    state: [u64; 8],
    buf: [u8; BLOCK],
    /// Bytes held in `buf`, 0 to `BLOCK`. A full block stays buffered until more
    /// input arrives, because the last block is compressed with the final flag.
    used: usize,
    /// Total input length in bytes; RFC 7693 allows up to 2^128 - 1.
    len: u128,
}

impl Blake2b512 {
    pub(crate) fn new() -> Self {
        Self {
            state: initial_state(DIGEST_LEN),
            buf: [0; BLOCK],
            used: 0,
            len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = u128::try_from(input.len()).map_err(|_| UpdateError::InputTooLong)?;
        let len = self
            .len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;
        // Bytes compressed so far; each compression advances it by one block.
        let mut counter = self.len - self.used as u128;
        self.len = len;

        while !input.is_empty() {
            if self.used == BLOCK {
                counter += BLOCK as u128;
                compress(&mut self.state, &self.buf, counter, false);
                self.used = 0;
            }
            if self.used == 0 && input.len() > BLOCK {
                let (block, rest) = input.split_first_chunk::<BLOCK>().expect("one block");
                counter += BLOCK as u128;
                compress(&mut self.state, block, counter, false);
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
    pub(crate) fn finalize(mut self) -> [u8; 64] {
        self.buf[self.used..].fill(0);
        compress(&mut self.state, &self.buf, self.len, true);
        let mut out = [0; 64];
        for (bytes, word) in out.chunks_exact_mut(8).zip(self.state) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// RFC 7693 section 2.5 and 3.3: h = IV with parameter block word p[0] = 0x0101kknn
/// folded into h[0], for key length kk = 0 and digest length `digest_len`.
fn initial_state(digest_len: u8) -> [u64; 8] {
    let mut state = IV;
    state[0] ^= 0x0101_0000 ^ u64::from(digest_len);
    state
}

/// Compression function F, RFC 7693 section 3.2. `counter` is the offset t, the
/// number of input bytes up to and including this block.
fn compress(state: &mut [u64; 8], block: &[u8; BLOCK], counter: u128, last: bool) {
    let mut m = [0u64; 16];
    for (word, bytes) in m.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_le_bytes(bytes.try_into().expect("one BLAKE2b word"));
    }

    let mut v = [0u64; 16];
    v[..8].copy_from_slice(state);
    v[8..].copy_from_slice(&IV);
    v[12] ^= counter as u64;
    v[13] ^= (counter >> 64) as u64;
    if last {
        v[14] = !v[14];
    }

    for round in 0..ROUNDS {
        let s = &SIGMA[round % 10];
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

/// Mixing function G, RFC 7693 section 3.1, with (R1, R2, R3, R4) = (32, 24, 16, 63).
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_overflowing_length_without_updating_state() {
        let mut blake = Blake2b512::new();
        blake.len = u128::MAX - BLOCK as u128;
        assert_eq!(blake.update(&[0xab; BLOCK]), Ok(()));
        assert_eq!(blake.len, u128::MAX);
        assert_eq!(blake.used, BLOCK);
        // The full block is still buffered: it is compressed only when more input follows.
        assert_eq!(blake.state, initial_state(DIGEST_LEN));
        let state = blake.state;
        assert_eq!(blake.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(blake.len, u128::MAX);
        assert_eq!(blake.state, state);
        assert_eq!(blake.used, BLOCK);
        assert_eq!(blake.buf, [0xab; BLOCK]);
        assert_eq!(blake.update(&[]), Ok(()));
        assert_eq!(blake.state, state);
    }
}
