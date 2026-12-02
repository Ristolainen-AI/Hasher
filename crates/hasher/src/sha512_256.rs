//! SHA-512/256 as specified by NIST FIPS 180-4 section 6.7. See `docs/sha512-256.md`.
use crate::UpdateError;
use crate::sha512::Sha512;
/// FIPS 180-4 section 5.3.6.2, the output of the SHA-512/t IV generation
/// function of section 5.3.6 for t = 256.
const IV: [u64; 8] = [
    0x22312194fc2bf72c,
    0x9f555fa3c84c64c2,
    0x2393b86b6f53b151,
    0x963877195940eabd,
    0x96283ee2a88effe3,
    0xbe5e1e2553863992,
    0x2b0199fc2c85b8aa,
    0x0eb72ddc81c52ca2,
];
pub(crate) struct Sha512_256 {
    inner: Sha512,
}
impl Sha512_256 {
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
    /// The leftmost 256 bits: the first four state words, big-endian.
    pub(crate) fn finalize(self) -> [u8; 32] {
        let full = self.inner.finalize();
        let mut out = [0; 32];
        out.copy_from_slice(&full[..32]);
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
    /// is the initial value for hashing the ASCII string "SHA-512/256", and
    /// the eight words of that digest are the SHA-512/256 initial value.
    #[test]
    fn iv_matches_the_generation_function() {
        let modified = crate::iv64::IV.map(|word| word ^ 0xa5a5_a5a5_a5a5_a5a5);
        let mut generator = Sha512::with_initial_state(modified);
        generator.update(b"SHA-512/256").unwrap();
        let digest = generator.finalize();
        let derived: Vec<u64> = digest
            .chunks_exact(8)
            .map(|word| u64::from_be_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(derived, IV);
    }
}
