//! SHA-1 as specified in NIST FIPS 180-4. See `docs/sha1.md`.
use crate::InputTooLong;

const BLOCK: usize = 64;
const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

pub(crate) struct Sha1 {
    state: [u32; 5],
    buf: [u8; BLOCK],
    used: usize,
    bits: u64,
}

impl Sha1 {
    pub(crate) fn new() -> Self {
        Self {
            state: IV,
            buf: [0; BLOCK],
            used: 0,
            bits: 0,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), InputTooLong> {
        let added = u64::try_from(input.len())
            .ok()
            .and_then(|n| n.checked_mul(8))
            .ok_or(InputTooLong)?;
        let bits = self.bits.checked_add(added).ok_or(InputTooLong)?;
        if self.used > 0 {
            let count = input.len().min(BLOCK - self.used);
            self.buf[self.used..self.used + count].copy_from_slice(&input[..count]);
            self.used += count;
            input = &input[count..];
            if self.used == BLOCK {
                compress(&mut self.state, &self.buf);
                self.used = 0;
            } else {
                self.bits = bits;
                return Ok(());
            }
        }
        let mut chunks = input.chunks_exact(BLOCK);
        for chunk in &mut chunks {
            compress(&mut self.state, chunk.try_into().expect("SHA-1 block"));
        }
        let tail = chunks.remainder();
        self.buf[..tail.len()].copy_from_slice(tail);
        self.used = tail.len();
        self.bits = bits;
        Ok(())
    }

    pub(crate) fn finalize(mut self) -> [u8; 20] {
        self.buf[self.used] = 0x80;
        self.buf[self.used + 1..].fill(0);
        if self.used >= 56 {
            compress(&mut self.state, &self.buf);
            self.buf.fill(0);
        }
        self.buf[56..].copy_from_slice(&self.bits.to_be_bytes());
        compress(&mut self.state, &self.buf);
        let mut out = [0; 20];
        for (word, bytes) in self.state.into_iter().zip(out.chunks_exact_mut(4)) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 5], block: &[u8; BLOCK]) {
    let mut w = [0u32; 80];
    for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().expect("SHA-1 word"));
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, word) in w.into_iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | (!b & d), 0x5a827999),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let t = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        [a, b, c, d, e] = [t, a, b.rotate_left(30), c, d];
    }
    for (x, y) in state.iter_mut().zip([a, b, c, d, e]) {
        *x = x.wrapping_add(y);
    }
}
