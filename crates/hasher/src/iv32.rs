//! The eight 32-bit initial values shared by SHA-256, BLAKE2s and BLAKE3.

/// The SHA-256 initial hash value H(0), NIST FIPS 180-4 section 5.3.3: the first
/// 32 bits of the fractional parts of the square roots of the first eight primes.
/// RFC 7693 section 2.6 defines the BLAKE2s IV as the same eight words, and the
/// BLAKE3 specification (section 2.2, Table 1) takes its IV from BLAKE2s.
pub(crate) const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
