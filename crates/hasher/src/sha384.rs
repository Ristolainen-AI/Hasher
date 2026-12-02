//! SHA-384 as specified by NIST FIPS 180-4 section 6.5. See `docs/sha384.md`.
use crate::UpdateError;
use crate::sha512::Sha512;
/// FIPS 180-4 section 5.3.4.
const IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
pub(crate) struct Sha384 {
    inner: Sha512,
}
impl Sha384 {
    pub(crate) fn new() -> Self {
        Self {
            inner: Sha512::with_initial_state(IV),
        }
    }
    /// See `Sha512::with_simd`.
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
    /// The leftmost 384 bits: the first six state words, big-endian.
    pub(crate) fn finalize(self) -> [u8; 48] {
        let full = self.inner.finalize();
        let mut out = [0; 48];
        out.copy_from_slice(&full[..48]);
        out
    }
}
