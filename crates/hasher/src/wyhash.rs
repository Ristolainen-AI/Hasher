//! wyhash as Wang Yi's `wyhash.h` defines it: the function
//! `wyhash(const void *key, size_t len, uint64_t seed, const uint64_t *secret)`
//! of final version 4.2, unchanged in the header's version 4.3, with the
//! default secret `_wyp` (The Unlicense). There is no other specification;
//! the constants and steps below are those of that header, with its defaults
//! `WYHASH_CONDOM 1` and `WYHASH_32BIT_MUM 0` (the full 64 x 64 -> 128-bit
//! multiply, whose halves replace the operands) and little-endian reads. See
//! the implementation guide at repository path `docs/wyhash.md`.
//!
//! The reference consumes 48-byte blocks while at least 48 bytes remain,
//! then 16-byte steps while more than 16 remain, then reads the last 16
//! bytes of the whole input, which can overlap bytes already consumed. A
//! block can be consumed as soon as its 48 bytes have arrived, so the state
//! streams: it holds the bytes after the last whole block (at most 47) and
//! the last 16 bytes of that block, and runs the 16-byte steps and the final
//! mix in `finalize`.

use crate::UpdateError;

/// The size of one block of the three-lane loop.
const BLOCK: usize = 48;

/// The default secret `_wyp` of final version 4.2.
const SECRET: [u64; 4] = [
    0x2d35_8dcc_aa6c_78a5,
    0x8bb8_4b93_962e_acc9,
    0x4b33_a62e_d433_d4a3,
    0x4d5a_2da5_1de1_aa47,
];

/// `_wymum`: the 128-bit product of `a` and `b` as (low, high) halves, which
/// replace the operands (`WYHASH_CONDOM 1`).
fn wymum(a: u64, b: u64) -> (u64, u64) {
    let product = u128::from(a) * u128::from(b);
    (product as u64, (product >> 64) as u64)
}

/// `_wymix`: the XOR of the two halves of the product.
fn wymix(a: u64, b: u64) -> u64 {
    let (low, high) = wymum(a, b);
    low ^ high
}

/// `_wyr8`: 8 bytes at `offset`, little-endian.
fn wyr8(s: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(s[offset..offset + 8].try_into().expect("8 bytes"))
}

/// `_wyr4`: 4 bytes at `offset`, little-endian, widened.
fn wyr4(s: &[u8], offset: usize) -> u64 {
    u64::from(u32::from_le_bytes(
        s[offset..offset + 4].try_into().expect("4 bytes"),
    ))
}

/// `_wyr3`: the first, middle and last of 1 to 3 bytes.
fn wyr3(s: &[u8]) -> u64 {
    let k = s.len();
    (u64::from(s[0]) << 16) | (u64::from(s[k >> 1]) << 8) | u64::from(s[k - 1])
}

/// The wyhash state.
pub(crate) struct Wyhash {
    /// The `seed` lane: the mixed seed, then the first lane of the loop.
    seed: u64,
    /// The second and third lanes, `see1` and `see2`.
    see1: u64,
    see2: u64,
    /// The bytes after the last consumed block, at most 47.
    pending: [u8; BLOCK],
    pending_len: usize,
    /// The last 16 bytes of the last consumed block, which the final read of
    /// the last 16 input bytes can reach back into.
    last16: [u8; 16],
    /// The total length, which enters the final mix.
    total_len: u64,
}

impl Wyhash {
    /// The state for `wyhash(key, len, seed, _wyp)`.
    pub(crate) fn new(seed: u64) -> Self {
        // `seed ^= _wymix(seed ^ secret[0], secret[1])`; `see1` and `see2`
        // start from that value.
        let seed = seed ^ wymix(seed ^ SECRET[0], SECRET[1]);
        Self {
            seed,
            see1: seed,
            see2: seed,
            pending: [0; BLOCK],
            pending_len: 0,
            last16: [0; 16],
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(bytes.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.total_len = self
            .total_len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;

        if self.pending_len != 0 {
            let take = bytes.len().min(BLOCK - self.pending_len);
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&bytes[..take]);
            self.pending_len += take;
            bytes = &bytes[take..];
            if self.pending_len < BLOCK {
                return Ok(());
            }
            let block = self.pending;
            self.block(&block);
            self.pending_len = 0;
        }
        let mut blocks = bytes.chunks_exact(BLOCK);
        for block in &mut blocks {
            self.block(block);
        }
        let tail = blocks.remainder();
        self.pending[..tail.len()].copy_from_slice(tail);
        self.pending_len = tail.len();
        Ok(())
    }

    /// One iteration of the `do { ... } while (i >= 48)` loop. The reference
    /// enters it when the input has at least 48 bytes and repeats it while
    /// 48 remain, so every whole 48-byte block from the start is consumed,
    /// whatever follows.
    fn block(&mut self, p: &[u8]) {
        self.seed = wymix(wyr8(p, 0) ^ SECRET[1], wyr8(p, 8) ^ self.seed);
        self.see1 = wymix(wyr8(p, 16) ^ SECRET[2], wyr8(p, 24) ^ self.see1);
        self.see2 = wymix(wyr8(p, 32) ^ SECRET[3], wyr8(p, 40) ^ self.see2);
        self.last16.copy_from_slice(&p[BLOCK - 16..]);
    }

    /// The 64-bit result; `lib.rs` writes it big-endian, as for XXH64.
    pub(crate) fn finalize(self) -> u64 {
        let len = self.total_len;
        let tail = &self.pending[..self.pending_len];
        let mut seed = self.seed;
        let (a, b);
        if len <= 16 {
            // The whole input is `tail`.
            let n = tail.len();
            if n >= 4 {
                let quarter = (n >> 3) << 2;
                a = (wyr4(tail, 0) << 32) | wyr4(tail, quarter);
                b = (wyr4(tail, n - 4) << 32) | wyr4(tail, n - 4 - quarter);
            } else if n > 0 {
                a = wyr3(tail);
                b = 0;
            } else {
                a = 0;
                b = 0;
            }
        } else {
            if len >= BLOCK as u64 {
                seed ^= self.see1 ^ self.see2;
            }
            // `while (i > 16)`: 16-byte steps over the bytes after the
            // blocks, `i` of them.
            let mut i = tail.len();
            let mut p = 0;
            while i > 16 {
                seed = wymix(wyr8(tail, p) ^ SECRET[1], wyr8(tail, p + 8) ^ seed);
                i -= 16;
                p += 16;
            }
            // `a = _wyr8(p + i - 16); b = _wyr8(p + i - 8)`: the last 16
            // bytes of the input, reaching back into the last block when
            // fewer than 16 bytes follow it.
            let mut last = [0; 32];
            last[..16].copy_from_slice(&self.last16);
            let mut end = 16;
            let from = tail.len().saturating_sub(16);
            last[16..16 + tail.len() - from].copy_from_slice(&tail[from..]);
            end += tail.len() - from;
            a = wyr8(&last, end - 16);
            b = wyr8(&last, end - 8);
        }
        let (a, b) = wymum(a ^ SECRET[1], b ^ seed);
        wymix(a ^ SECRET[0] ^ len, b ^ SECRET[1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `wyhash` over a whole input, transcribed from the reference with its
    /// pointer and counter: the form the streaming state is checked against.
    fn wyhash(key: &[u8], seed: u64) -> u64 {
        let len = key.len();
        let mut seed = seed ^ wymix(seed ^ SECRET[0], SECRET[1]);
        let (a, b);
        if len <= 16 {
            if len >= 4 {
                a = (wyr4(key, 0) << 32) | wyr4(key, (len >> 3) << 2);
                b = (wyr4(key, len - 4) << 32) | wyr4(key, len - 4 - ((len >> 3) << 2));
            } else if len > 0 {
                a = wyr3(key);
                b = 0;
            } else {
                a = 0;
                b = 0;
            }
        } else {
            let mut i = len;
            let mut p = 0;
            if i >= 48 {
                let (mut see1, mut see2) = (seed, seed);
                loop {
                    seed = wymix(wyr8(key, p) ^ SECRET[1], wyr8(key, p + 8) ^ seed);
                    see1 = wymix(wyr8(key, p + 16) ^ SECRET[2], wyr8(key, p + 24) ^ see1);
                    see2 = wymix(wyr8(key, p + 32) ^ SECRET[3], wyr8(key, p + 40) ^ see2);
                    p += 48;
                    i -= 48;
                    if i < 48 {
                        break;
                    }
                }
                seed ^= see1 ^ see2;
            }
            while i > 16 {
                seed = wymix(wyr8(key, p) ^ SECRET[1], wyr8(key, p + 8) ^ seed);
                i -= 16;
                p += 16;
            }
            a = wyr8(key, p + i - 16);
            b = wyr8(key, p + i - 8);
        }
        let (a, b) = wymum(a ^ SECRET[1], b ^ seed);
        wymix(a ^ SECRET[0] ^ len as u64, b ^ SECRET[1])
    }

    #[test]
    fn wyhash_mum_is_the_full_product() {
        let (low, high) = wymum(u64::MAX, u64::MAX);
        assert_eq!((low, high), (1, u64::MAX - 1));
        assert_eq!(wymix(u64::MAX, u64::MAX), (u64::MAX - 1) ^ 1);
    }

    /// Every split of inputs around the 16- and 48-byte edges gives the same
    /// result as the whole-input form.
    #[test]
    fn wyhash_streaming_matches_the_whole_input_form() {
        let input = (0..300u32).map(|i| (i * 13 + 5) as u8).collect::<Vec<_>>();
        for len in [
            0, 1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 111, 112,
            113, 143, 144, 145, 300,
        ] {
            for seed in [0, 1, u64::MAX] {
                let expected = wyhash(&input[..len], seed);
                for split in 0..=len {
                    let mut state = Wyhash::new(seed);
                    state.update(&input[..split]).unwrap();
                    state.update(&input[split..len]).unwrap();
                    assert_eq!(state.finalize(), expected, "length {len}, split {split}");
                }
                let mut state = Wyhash::new(seed);
                for byte in input[..len].chunks(1) {
                    state.update(byte).unwrap();
                }
                assert_eq!(state.finalize(), expected, "length {len}, bytes");
            }
        }
    }

    #[test]
    fn wyhash_length_counter_overflow_is_an_error() {
        let mut state = Wyhash::new(0);
        state.total_len = u64::MAX;
        assert_eq!(state.update(b"x"), Err(UpdateError::InputTooLong));
        assert_eq!(state.update(b""), Ok(()));
    }
}
