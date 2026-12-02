//! The eight 64-bit initial values shared by SHA-512 and BLAKE2b.

/// The SHA-512 initial hash value H(0), NIST FIPS 180-4 section 5.3.5: the first
/// 64 bits of the fractional parts of the square roots of the first eight primes.
/// RFC 7693 section 2.6 defines the BLAKE2b IV as the same eight words.
pub(crate) const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];
