//! SHA-512 as specified by NIST FIPS 180-4. See `docs/sha512.md`.
use crate::UpdateError;
#[cfg(feature = "sha512")]
use crate::iv64::IV;
pub(crate) const BLOCK: usize = 128;
pub(crate) const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];
// The accelerated back end exists only with the `simd` feature on AArch64.
// Without it, `Sha512` has no back-end field and `update` and `finalize`
// call the portable `compress` directly.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::Sha3;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
pub(crate) fn accelerated() -> bool {
    Sha3::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
pub(crate) fn accelerated() -> bool {
    false
}

pub(crate) struct Sha512 {
    state: [u64; 8],
    buf: [u8; BLOCK],
    used: usize,
    bits: u128,
    /// The SHA-512 instructions, chosen once by `with_simd`; `None` runs the
    /// portable `compress`.
    #[cfg(all(feature = "simd", target_arch = "aarch64"))]
    sha3: Option<Sha3>,
}
impl Sha512 {
    #[cfg(feature = "sha512")]
    pub(crate) fn new() -> Self {
        Self::with_initial_state(IV)
    }
    /// Start from a caller-supplied initial hash value; SHA-384, SHA-512/256
    /// and SHA-512/224 share this core.
    pub(crate) fn with_initial_state(state: [u64; 8]) -> Self {
        Self {
            state,
            buf: [0; BLOCK],
            used: 0,
            bits: 0,
            #[cfg(all(feature = "simd", target_arch = "aarch64"))]
            sha3: None,
        }
    }
    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    #[cfg(all(feature = "simd", target_arch = "aarch64"))]
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        if simd {
            self.sha3 = Sha3::detect();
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
        return self.sha3.is_some();
        #[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
        return false;
    }
    /// Compresses the full buffered block.
    #[inline(always)]
    fn compress_buf(&mut self) {
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        if let Some(sha3) = self.sha3 {
            sha3.compress_sha512(&mut self.state, &self.buf);
            return;
        }
        compress(&mut self.state, &self.buf);
    }
    pub(crate) fn update(&mut self, mut input: &[u8]) -> Result<(), UpdateError> {
        let n = (input.len() as u128)
            .checked_mul(8)
            .ok_or(UpdateError::InputTooLong)?;
        self.bits = self.bits.checked_add(n).ok_or(UpdateError::InputTooLong)?;
        if self.used > 0 {
            let take = input.len().min(BLOCK - self.used);
            self.buf[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            input = &input[take..];
            if self.used == BLOCK {
                self.compress_buf();
                self.used = 0
            } else {
                return Ok(());
            }
        }
        // The accelerated back end takes every whole block in one call.
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        if let Some(sha3) = self.sha3 {
            let (blocks, tail) = input.split_at(input.len() - input.len() % BLOCK);
            sha3.compress_sha512(&mut self.state, blocks);
            self.buf[..tail.len()].copy_from_slice(tail);
            self.used = tail.len();
            return Ok(());
        }
        let mut chunks = input.chunks_exact(BLOCK);
        for c in &mut chunks {
            compress(&mut self.state, c.try_into().unwrap())
        }
        let tail = chunks.remainder();
        self.buf[..tail.len()].copy_from_slice(tail);
        self.used = tail.len();
        Ok(())
    }
    pub(crate) fn finalize(mut self) -> [u8; 64] {
        self.buf[self.used] = 0x80;
        self.buf[self.used + 1..].fill(0);
        if self.used >= 112 {
            self.compress_buf();
            self.buf.fill(0)
        }
        self.buf[112..].copy_from_slice(&self.bits.to_be_bytes());
        self.compress_buf();
        let mut out = [0; 64];
        for (w, b) in self.state.into_iter().zip(out.chunks_exact_mut(8)) {
            b.copy_from_slice(&w.to_be_bytes())
        }
        out
    }
}
fn compress(s: &mut [u64; 8], b: &[u8; BLOCK]) {
    let mut w = [0u64; 80];
    for (x, y) in w.iter_mut().zip(b.chunks_exact(8)) {
        *x = u64::from_be_bytes(y.try_into().unwrap())
    }
    for i in 16..80 {
        let x = w[i - 15];
        let y = w[i - 2];
        w[i] = (y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6))
            .wrapping_add(w[i - 7])
            .wrapping_add(x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7))
            .wrapping_add(w[i - 16])
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
    for (x, k) in w.into_iter().zip(K) {
        let t = h
            .wrapping_add(e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(k)
            .wrapping_add(x);
        let u = (a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        [a, b, c, d, e, f, g, h] = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g]
    }
    for (x, y) in s.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *x = x.wrapping_add(y)
    }
}
