//! rapidhash V3 as Nicolas De Carli's `rapidhash.h` defines it: the function
//! `rapidhash_withSeed(key, len, seed)`, which is
//! `rapidhash_internal(key, len, seed, rapid_secret)`, of the current release
//! V3 (MIT), with the default secret `rapid_secret`, the header's default
//! `RAPIDHASH_FAST` (the plain 64 x 64 -> 128-bit multiply, whose halves
//! replace the operands, not `RAPIDHASH_PROTECTED`) and little-endian reads.
//! `rapidhash(key, len)` is the same function with seed 0. There is no other
//! specification; the constants and steps below are those of that header.
//! `rapidhashMicro` and `rapidhashNano`, which differ on longer inputs, and
//! the earlier V1 and V2 are not implemented. See the implementation guide at
//! repository path `docs/rapidhash-v3.md`.
//!
//! Over 112 bytes the reference consumes 112-byte blocks in seven lanes while
//! MORE than 112 bytes remain (`do { ... } while (i > 112)`), so a block that
//! ends the input is never consumed by the loop: it goes to the 16-byte steps
//! after it. Then it reads the last 16 bytes of the whole input, which can
//! reach back into the last block, and mixes in `i`, the number of bytes
//! after the last block (the whole length for inputs of up to 112 bytes),
//! not the total length. The state streams: it holds back up to 112 bytes
//! until more input shows that they are not the end, keeps the last 16 bytes
//! of the last consumed block, and runs the steps and the final mix in
//! `finalize`. It has no length counter, so `update` cannot fail.

/// The size of one block of the seven-lane loop.
const BLOCK: usize = 112;

/// The number of lanes, `seed` and `see1` to `see6`.
const LANES: usize = 7;

/// The default secret `rapid_secret` of V3.
const SECRET: [u64; 8] = [
    0x2d35_8dcc_aa6c_78a5,
    0x8bb8_4b93_962e_acc9,
    0x4b33_a62e_d433_d4a3,
    0x4d5a_2da5_1de1_aa47,
    0xa076_1d64_78bd_642f,
    0xe703_7ed1_a0b4_28db,
    0x90ed_1765_281c_388c,
    0xaaaa_aaaa_aaaa_aaaa,
];

/// `rapid_mum`: the 128-bit product of `a` and `b` as (low, high) halves,
/// which replace the operands (`RAPIDHASH_FAST`).
fn mum(a: u64, b: u64) -> (u64, u64) {
    let product = u128::from(a) * u128::from(b);
    (product as u64, (product >> 64) as u64)
}

/// `rapid_mix`: the XOR of the two halves of the product.
fn mix(a: u64, b: u64) -> u64 {
    let (low, high) = mum(a, b);
    low ^ high
}

/// `rapid_read64`: 8 bytes at `offset`, little-endian.
fn read64(s: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(s[offset..offset + 8].try_into().expect("8 bytes"))
}

/// `rapid_read32`: 4 bytes at `offset`, little-endian, widened.
fn read32(s: &[u8], offset: usize) -> u64 {
    u64::from(u32::from_le_bytes(
        s[offset..offset + 4].try_into().expect("4 bytes"),
    ))
}

/// The secret index of each of the six 16-byte steps after the blocks, the
/// `if (i > 16)`, `if (i > 32)`, ... `if (i > 96)` chain.
const STEP_SECRETS: [usize; 6] = [2, 2, 1, 1, 2, 1];

/// The rapidhash V3 state.
pub(crate) struct RapidhashV3 {
    /// The lanes `seed` and `see1` to `see6`, each starting from the mixed
    /// seed.
    lanes: [u64; LANES],
    /// The bytes after the last consumed block, at most 112, held back until
    /// more input arrives because the loop never consumes the last block.
    pending: [u8; BLOCK],
    pending_len: usize,
    /// Whether the loop has consumed a block, so that the input is longer
    /// than 112 bytes.
    blocks: bool,
    /// The last 16 bytes of the last consumed block, which the final read of
    /// the last 16 input bytes can reach back into.
    last16: [u8; 16],
}

impl RapidhashV3 {
    /// The state for `rapidhash_withSeed(key, len, seed)`.
    pub(crate) fn new(seed: u64) -> Self {
        // `seed ^= rapid_mix(seed ^ secret[2], secret[1])`; the lanes start
        // from that value.
        let seed = seed ^ mix(seed ^ SECRET[2], SECRET[1]);
        Self {
            lanes: [seed; LANES],
            pending: [0; BLOCK],
            pending_len: 0,
            blocks: false,
            last16: [0; 16],
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        if self.pending_len != 0 {
            let take = bytes.len().min(BLOCK - self.pending_len);
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&bytes[..take]);
            self.pending_len += take;
            bytes = &bytes[take..];
            if bytes.is_empty() {
                return;
            }
            // The held block is full and more input follows it.
            let block = self.pending;
            self.block(&block);
            self.pending_len = 0;
        }
        while bytes.len() > BLOCK {
            let (block, rest) = bytes.split_at(BLOCK);
            self.block(block);
            bytes = rest;
        }
        self.pending[..bytes.len()].copy_from_slice(bytes);
        self.pending_len = bytes.len();
    }

    /// One iteration of the `do { ... } while (i > 112)` loop, for a block
    /// that more input follows.
    fn block(&mut self, p: &[u8]) {
        for (lane, (state, secret)) in self.lanes.iter_mut().zip(SECRET).enumerate() {
            *state = mix(
                read64(p, 16 * lane) ^ secret,
                read64(p, 16 * lane + 8) ^ *state,
            );
        }
        self.last16.copy_from_slice(&p[BLOCK - 16..]);
        self.blocks = true;
    }

    /// The 64-bit result; `lib.rs` writes it big-endian, as for XXH64.
    pub(crate) fn finalize(self) -> u64 {
        let tail = &self.pending[..self.pending_len];
        // `i`: the whole length up to 112 bytes, else the bytes after the
        // last block (1 to 112).
        let i = tail.len();
        let mut seed = self.lanes[0];
        let (mut a, mut b);
        if !self.blocks && i <= 16 {
            // The whole input is `tail`.
            if i >= 4 {
                seed ^= i as u64;
                if i >= 8 {
                    a = read64(tail, 0);
                    b = read64(tail, i - 8);
                } else {
                    a = read32(tail, 0);
                    b = read32(tail, i - 4);
                }
            } else if i > 0 {
                a = (u64::from(tail[0]) << 45) | u64::from(tail[i - 1]);
                b = u64::from(tail[i >> 1]);
            } else {
                a = 0;
                b = 0;
            }
        } else {
            if self.blocks {
                let [_, see1, mut see2, see3, mut see4, see5, see6] = self.lanes;
                seed ^= see1;
                see2 ^= see3;
                see4 ^= see5;
                seed ^= see6;
                see2 ^= see4;
                seed ^= see2;
            }
            // `if (i > 16) { ... if (i > 32) { ... } }`: one step for each
            // whole 16 bytes before the last 16, at most six.
            for (step, secret) in STEP_SECRETS.into_iter().enumerate() {
                if i <= 16 * (step + 1) {
                    break;
                }
                let p = 16 * step;
                seed = mix(read64(tail, p) ^ SECRET[secret], read64(tail, p + 8) ^ seed);
            }
            // `a = rapid_read64(p + i - 16) ^ i; b = rapid_read64(p + i - 8)`:
            // the last 16 bytes of the input, reaching back into the last
            // block when fewer than 16 bytes follow it.
            let mut last = [0; 32];
            last[..16].copy_from_slice(&self.last16);
            let from = i.saturating_sub(16);
            last[16..16 + i - from].copy_from_slice(&tail[from..]);
            let end = 16 + i - from;
            a = read64(&last, end - 16) ^ i as u64;
            b = read64(&last, end - 8);
        }
        a ^= SECRET[1];
        b ^= seed;
        let (a, b) = mum(a, b);
        mix(a ^ SECRET[7], b ^ SECRET[1] ^ i as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `rapidhash_internal` over a whole input, transcribed from the
    /// reference with its pointer and counter: the form the streaming state
    /// is checked against.
    fn rapidhash(key: &[u8], seed: u64) -> u64 {
        let len = key.len();
        let mut seed = seed ^ mix(seed ^ SECRET[2], SECRET[1]);
        let (mut a, mut b);
        let mut i = len;
        if len <= 16 {
            if len >= 4 {
                seed ^= len as u64;
                if len >= 8 {
                    a = read64(key, 0);
                    b = read64(key, len - 8);
                } else {
                    a = read32(key, 0);
                    b = read32(key, len - 4);
                }
            } else if len > 0 {
                a = (u64::from(key[0]) << 45) | u64::from(key[len - 1]);
                b = u64::from(key[len >> 1]);
            } else {
                a = 0;
                b = 0;
            }
        } else {
            let mut p = 0;
            if len > 112 {
                let mut see = [seed; 6];
                loop {
                    seed = mix(read64(key, p) ^ SECRET[0], read64(key, p + 8) ^ seed);
                    for (k, lane) in see.iter_mut().enumerate() {
                        let q = p + 16 * (k + 1);
                        *lane = mix(read64(key, q) ^ SECRET[k + 1], read64(key, q + 8) ^ *lane);
                    }
                    p += 112;
                    i -= 112;
                    if i <= 112 {
                        break;
                    }
                }
                let [see1, mut see2, see3, mut see4, see5, see6] = see;
                seed ^= see1;
                see2 ^= see3;
                see4 ^= see5;
                seed ^= see6;
                see2 ^= see4;
                seed ^= see2;
            }
            if i > 16 {
                seed = mix(read64(key, p) ^ SECRET[2], read64(key, p + 8) ^ seed);
                if i > 32 {
                    seed = mix(read64(key, p + 16) ^ SECRET[2], read64(key, p + 24) ^ seed);
                    if i > 48 {
                        seed = mix(read64(key, p + 32) ^ SECRET[1], read64(key, p + 40) ^ seed);
                        if i > 64 {
                            seed = mix(read64(key, p + 48) ^ SECRET[1], read64(key, p + 56) ^ seed);
                            if i > 80 {
                                seed = mix(
                                    read64(key, p + 64) ^ SECRET[2],
                                    read64(key, p + 72) ^ seed,
                                );
                                if i > 96 {
                                    seed = mix(
                                        read64(key, p + 80) ^ SECRET[1],
                                        read64(key, p + 88) ^ seed,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            a = read64(key, p + i - 16) ^ i as u64;
            b = read64(key, p + i - 8);
        }
        a ^= SECRET[1];
        b ^= seed;
        let (a, b) = mum(a, b);
        mix(a ^ SECRET[7], b ^ SECRET[1] ^ i as u64)
    }

    #[test]
    fn rapidhash_v3_mum_is_the_full_product() {
        let (low, high) = mum(u64::MAX, u64::MAX);
        assert_eq!((low, high), (1, u64::MAX - 1));
        assert_eq!(mix(u64::MAX, u64::MAX), (u64::MAX - 1) ^ 1);
    }

    /// Every split of inputs around the 16-byte short path, the 16-byte steps
    /// and the 112-byte blocks gives the same result as the whole-input form.
    #[test]
    fn rapidhash_v3_streaming_matches_the_whole_input_form() {
        let input = (0..500u32).map(|i| (i * 13 + 5) as u8).collect::<Vec<_>>();
        for len in [
            0, 1, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 48, 49, 64, 65, 80, 81, 96, 97, 111, 112,
            113, 127, 128, 129, 223, 224, 225, 240, 336, 337, 500,
        ] {
            for seed in [0, 1, u64::MAX] {
                let expected = rapidhash(&input[..len], seed);
                for split in 0..=len {
                    let mut state = RapidhashV3::new(seed);
                    state.update(&input[..split]);
                    state.update(&input[split..len]);
                    assert_eq!(state.finalize(), expected, "length {len}, split {split}");
                }
                let mut state = RapidhashV3::new(seed);
                for byte in input[..len].chunks(1) {
                    state.update(byte);
                }
                assert_eq!(state.finalize(), expected, "length {len}, bytes");
            }
        }
    }

    /// A block that ends the input is held back, not consumed.
    #[test]
    fn rapidhash_v3_holds_back_a_block_that_ends_the_input() {
        let input = [7u8; 2 * BLOCK];
        let mut state = RapidhashV3::new(0);
        state.update(&input[..BLOCK]);
        assert!(!state.blocks);
        assert_eq!(state.pending_len, BLOCK);
        state.update(&input[BLOCK..]);
        assert!(state.blocks);
        assert_eq!(state.pending_len, BLOCK);
        assert_eq!(state.finalize(), rapidhash(&input, 0));
    }
}
