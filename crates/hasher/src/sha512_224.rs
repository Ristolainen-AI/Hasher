//! SHA-512/224 as specified by NIST FIPS 180-4 section 6.7. See `docs/sha512-224.md`.
use crate::UpdateError;
use crate::sha512::Sha512;
/// FIPS 180-4 section 5.3.6.1, the output of the SHA-512/t IV generation
/// function of section 5.3.6 for t = 224.
const IV: [u64; 8] = [
    0x8c3d37c819544da2,
    0x73e1996689dcd4d6,
    0x1dfab7ae32ff9c82,
    0x679dd514582f9fcf,
    0x0f6d2b697bd44da8,
    0x77e36f7304c48942,
    0x3f9d85a86a1d36c8,
    0x1112e6ad91d692a1,
];
pub(crate) struct Sha512_224 {
    inner: Sha512,
}
impl Sha512_224 {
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
    /// The leftmost 224 bits: the first three state words and the high half
    /// of the fourth, big-endian.
    pub(crate) fn finalize(self) -> [u8; 28] {
        let full = self.inner.finalize();
        let mut out = [0; 28];
        out.copy_from_slice(&full[..28]);
        out
    }
}

// The derivation starts from the SHA-512 initial value, which is compiled in
// only with the `sha512` (or `blake2b-512`) feature.
#[cfg(all(test, feature = "sha512"))]
mod tests {
    use super::IV;
    use crate::sha512::Sha512;

    /// The SHA-512/t IV generation function of FIPS 180-4 section 5.3.6: the
    /// SHA-512 initial value with every word XORed with `a5a5a5a5a5a5a5a5`
    /// is the initial value for hashing the ASCII string "SHA-512/224", and
    /// the eight words of that digest are the SHA-512/224 initial value.
    #[test]
    fn iv_matches_the_generation_function() {
        let modified = crate::iv64::IV.map(|word| word ^ 0xa5a5_a5a5_a5a5_a5a5);
        let mut generator = Sha512::with_initial_state(modified);
        generator.update(b"SHA-512/224").unwrap();
        let digest = generator.finalize();
        let derived: Vec<u64> = digest
            .chunks_exact(8)
            .map(|word| u64::from_be_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(derived, IV);
    }
}
