//! FNV-1a, the Fowler/Noll/Vo hash in the form RFC 9923 section 2 gives as
//! pseudocode: start from the offset basis, and for each octet XOR it into
//! the low bits of the hash, then multiply by the FNV prime modulo 2^n. The
//! constants are those of RFC 9923 section 5.
//! See the implementation guides at repository paths `docs/fnv1a-64.md` and
//! `docs/fnv1a-32.md`.

/// The 32-bit FNV prime, 2^24 + 2^8 + 0x93 (RFC 9923 section 5).
#[cfg(feature = "fnv1a-32")]
const PRIME_32: u32 = 0x0100_0193;

/// The 32-bit offset basis (RFC 9923 section 5): the 32-bit FNV-0 hash of
/// the string in section 2.2.
#[cfg(feature = "fnv1a-32")]
const OFFSET_BASIS_32: u32 = 0x811C_9DC5;

/// The 64-bit FNV prime, 2^40 + 2^8 + 0xB3 (RFC 9923 section 5).
#[cfg(feature = "fnv1a-64")]
const PRIME_64: u64 = 0x0000_0100_0000_01B3;

/// The 64-bit offset basis (RFC 9923 section 5): the 64-bit FNV-0 hash of
/// the string in section 2.2.
#[cfg(feature = "fnv1a-64")]
const OFFSET_BASIS_64: u64 = 0xCBF2_9CE4_8422_2325;

/// The FNV-1a 64 state: the hash so far, which is all the state there is.
#[cfg(feature = "fnv1a-64")]
pub(crate) struct Fnv1a64 {
    hash: u64,
}

#[cfg(feature = "fnv1a-64")]
impl Fnv1a64 {
    pub(crate) fn new() -> Self {
        Self {
            hash: OFFSET_BASIS_64,
        }
    }
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let mut hash = self.hash;
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME_64);
        }
        self.hash = hash;
    }
    pub(crate) fn finalize(self) -> u64 {
        self.hash
    }
}

/// The FNV-1a 32 state: the hash so far. The same steps as `Fnv1a64` in
/// 32-bit arithmetic; it is not the low half of the 64-bit hash.
#[cfg(feature = "fnv1a-32")]
pub(crate) struct Fnv1a32 {
    hash: u32,
}

#[cfg(feature = "fnv1a-32")]
impl Fnv1a32 {
    pub(crate) fn new() -> Self {
        Self {
            hash: OFFSET_BASIS_32,
        }
    }
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let mut hash = self.hash;
        for &byte in bytes {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(PRIME_32);
        }
        self.hash = hash;
    }
    pub(crate) fn finalize(self) -> u32 {
        self.hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The string of RFC 9923 section 2.2 whose FNV-0 hash is the offset
    /// basis, as the 32 octets `chongo <Landon Curt Noll> /\../\`.
    const BASIS_STRING: &[u8] = br"chongo <Landon Curt Noll> /\../\";

    #[cfg(feature = "fnv1a-64")]
    #[test]
    fn fnv1a_64_constants_follow_from_their_definitions() {
        assert_eq!(BASIS_STRING.len(), 32);
        assert_eq!(PRIME_64, (1 << 40) + (1 << 8) + 0xB3);
        // FNV-0: FNV-1 (multiply, then XOR) from a zero offset basis.
        let fnv0 = BASIS_STRING.iter().fold(0u64, |hash, &byte| {
            hash.wrapping_mul(PRIME_64) ^ u64::from(byte)
        });
        assert_eq!(fnv0, OFFSET_BASIS_64);
    }

    /// The RFC 9923 section 8.3 values for `a`, and the empty input, which
    /// leaves the offset basis.
    #[cfg(feature = "fnv1a-64")]
    #[test]
    fn fnv1a_64_steps_from_the_offset_basis() {
        assert_eq!(Fnv1a64::new().finalize(), OFFSET_BASIS_64);
        let mut state = Fnv1a64::new();
        state.update(b"a");
        assert_eq!(state.finalize(), 0xaf63_dc4c_8601_ec8c);
    }

    #[cfg(feature = "fnv1a-32")]
    #[test]
    fn fnv1a_32_constants_follow_from_their_definitions() {
        assert_eq!(PRIME_32, (1 << 24) + (1 << 8) + 0x93);
        let fnv0 = BASIS_STRING.iter().fold(0u32, |hash, &byte| {
            hash.wrapping_mul(PRIME_32) ^ u32::from(byte)
        });
        assert_eq!(fnv0, OFFSET_BASIS_32);
    }

    /// The RFC 9923 section 8.3 values for `a`, and the empty input.
    #[cfg(feature = "fnv1a-32")]
    #[test]
    fn fnv1a_32_steps_from_the_offset_basis() {
        assert_eq!(Fnv1a32::new().finalize(), OFFSET_BASIS_32);
        let mut state = Fnv1a32::new();
        state.update(b"a");
        assert_eq!(state.finalize(), 0xe40c_292c);
    }
}
