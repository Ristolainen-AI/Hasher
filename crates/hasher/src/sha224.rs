//! SHA-224 as specified by NIST FIPS 180-4 section 6.3. See `docs/sha224.md`.
use crate::UpdateError;
use crate::sha256::Sha256;
/// FIPS 180-4 section 5.3.2.
const IV: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];
pub(crate) struct Sha224 {
    inner: Sha256,
}
impl Sha224 {
    pub(crate) fn new() -> Self {
        Self {
            inner: Sha256::with_initial_state(IV),
        }
    }
    /// See `Sha256::with_simd`.
    pub(crate) fn with_simd(self, simd: bool) -> Self {
        Self {
            inner: self.inner.with_simd(simd),
        }
    }
    #[cfg(test)]
    pub(crate) fn is_accelerated(&self) -> bool {
        self.inner.is_accelerated()
    }
    pub(crate) fn update(&mut self, input: &[u8]) -> Result<(), UpdateError> {
        self.inner.update(input)
    }
    /// The leftmost 224 bits: the first seven state words, big-endian.
    pub(crate) fn finalize(self) -> [u8; 28] {
        let full = self.inner.finalize();
        let mut out = [0; 28];
        out.copy_from_slice(&full[..28]);
        out
    }
}
