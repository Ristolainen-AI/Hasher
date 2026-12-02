//! SHA-1 as specified in NIST FIPS 180-4. See `docs/sha1.md`.
use crate::UpdateError;

pub(crate) const BLOCK: usize = 64;
const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
/// FIPS 180-4 section 4.2.1: the constant of rounds 0-19, 20-39, 40-59 and 60-79.
pub(crate) const ROUND_CONSTANTS: [u32; 4] = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];

// The accelerated back end exists only with the `simd` feature on AArch64.
// Without it, `Sha1` has no back-end field and `update` and `finalize` call
// the portable `compress` directly.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::Sha2;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
pub(crate) fn accelerated() -> bool {
    Sha2::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
pub(crate) fn accelerated() -> bool {
    false
}

pub(crate) struct Sha1 {
    state: [u32; 5],
    buf: [u8; BLOCK],
    used: usize,
    bits: u64,
    /// The SHA-1 instructions, chosen once by `with_simd`; `None` runs the
    /// portable `compress`.
    #[cfg(all(feature = "simd", target_arch = "aarch64"))]
    sha2: Option<Sha2>,
}

impl Sha1 {
    pub(crate) fn new() -> Self {
        Self {
            state: IV,
            buf: [0; BLOCK],
            used: 0,
            bits: 0,
            #[cfg(all(feature = "simd", target_arch = "aarch64"))]
            sha2: None,
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    #[cfg(all(feature = "simd", target_arch = "aarch64"))]
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        if simd {
            self.sha2 = Sha2::detect();
        }
        self
    }

    /// No accelerated back end is compiled in: the state keeps the portable code.
    #[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
    pub(crate) fn with_simd(self, _simd: bool) -> Self {
        self
    }

    /// Whether this state compresses with an accelerated back end.
    #[cfg(test)]
    pub(crate) fn is_accelerated(&self) -> bool {
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        return self.sha2.is_some();
        #[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
        return false;
    }

    /// Compresses the full buffered block.
    #[inline(always)]
    fn compress_buf(&mut self) {
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        if let Some(sha2) = self.sha2 {
            sha2.compress_sha1(&mut self.state, &self.buf);
            return;
        }
        compress(&mut self.state, &self.buf);
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(input.len())
            .ok()
            .and_then(|n| n.checked_mul(8))
            .ok_or(UpdateError::InputTooLong)?;
        let bits = self
            .bits
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;
        if self.used > 0 {
            let count = input.len().min(BLOCK - self.used);
            self.buf[self.used..self.used + count].copy_from_slice(&input[..count]);
            self.used += count;
            input = &input[count..];
            if self.used == BLOCK {
                self.compress_buf();
                self.used = 0;
            } else {
                self.bits = bits;
                return Ok(());
            }
        }

        // The accelerated back end takes every whole block in one call.
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        if let Some(sha2) = self.sha2 {
            let (blocks, tail) = input.split_at(input.len() - input.len() % BLOCK);
            sha2.compress_sha1(&mut self.state, blocks);
            self.buf[..tail.len()].copy_from_slice(tail);
            self.used = tail.len();
            self.bits = bits;
            return Ok(());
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
            self.compress_buf();
            self.buf.fill(0);
        }
        self.buf[56..].copy_from_slice(&self.bits.to_be_bytes());
        self.compress_buf();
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
            0..=19 => ((b & c) | (!b & d), ROUND_CONSTANTS[0]),
            20..=39 => (b ^ c ^ d, ROUND_CONSTANTS[1]),
            40..=59 => ((b & c) | (b & d) | (c & d), ROUND_CONSTANTS[2]),
            _ => (b ^ c ^ d, ROUND_CONSTANTS[3]),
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
