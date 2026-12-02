//! The building blocks that CityHash64 (Google CityHash v1.1.1, `city.cc`)
//! and FarmHash Fingerprint64 (Google FarmHash 1.1, `farmhashna` in
//! `farmhash.cc`) share. FarmHash's `farmhashna` copies them from CityHash
//! v1.1 unchanged: the primes `k0`, `k1` and `k2`, `Fetch64`, `Fetch32`,
//! `ShiftMix`, `HashLen16(u, v, mul)`, `HashLen0to16`, `HashLen17to32` and
//! `WeakHashLen32WithSeeds`, and `HashLen16(u, v)`, which only CityHash64
//! calls. `HashLen33to64` and the loop over longer inputs differ between the
//! two and stay in `cityhash64.rs` and `farmhash.rs`.
//!
//! Rotations are right rotations and fetches little-endian: both references
//! load in host order and byte-swap on big-endian hosts, so their results are
//! the same everywhere.

/// The prime `k0`, between 2^63 and 2^64.
pub(crate) const K0: u64 = 0xc3a5_c85c_97cb_3127;
/// The prime `k1`.
pub(crate) const K1: u64 = 0xb492_b66f_be98_f273;
/// The prime `k2`, also the hash of the empty input.
pub(crate) const K2: u64 = 0x9ae1_6a3b_2f90_404f;

/// The multiplier `kMul` of `Hash128to64` (`city.h`, `farmhash.h`).
#[cfg(feature = "cityhash64")]
const K_MUL: u64 = 0x9ddf_ea08_eb38_2d69;

/// `Fetch64`: 8 bytes at `offset`, little-endian.
pub(crate) fn fetch64(s: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(s[offset..offset + 8].try_into().expect("8 bytes"))
}

/// `Fetch32`: 4 bytes at `offset`, little-endian, widened.
fn fetch32(s: &[u8], offset: usize) -> u64 {
    u64::from(u32::from_le_bytes(
        s[offset..offset + 4].try_into().expect("4 bytes"),
    ))
}

/// `ShiftMix`.
pub(crate) fn shift_mix(value: u64) -> u64 {
    value ^ (value >> 47)
}

/// `HashLen16(u, v, mul)`, Murmur-inspired.
pub(crate) fn hash_len16_mul(u: u64, v: u64, mul: u64) -> u64 {
    let mut a = (u ^ v).wrapping_mul(mul);
    a ^= a >> 47;
    let mut b = (v ^ a).wrapping_mul(mul);
    b ^= b >> 47;
    b.wrapping_mul(mul)
}

/// `HashLen16(u, v)`: `Hash128to64` of the 128-bit value with low half `u`
/// and high half `v`, which is `HashLen16(u, v, kMul)`.
#[cfg(feature = "cityhash64")]
pub(crate) fn hash_len16(u: u64, v: u64) -> u64 {
    hash_len16_mul(u, v, K_MUL)
}

/// `HashLen0to16`.
pub(crate) fn hash_len0to16(s: &[u8]) -> u64 {
    let len = s.len();
    let len64 = len as u64;
    if len >= 8 {
        let mul = K2.wrapping_add(len64 * 2);
        let a = fetch64(s, 0).wrapping_add(K2);
        let b = fetch64(s, len - 8);
        let c = b.rotate_right(37).wrapping_mul(mul).wrapping_add(a);
        let d = a.rotate_right(25).wrapping_add(b).wrapping_mul(mul);
        return hash_len16_mul(c, d, mul);
    }
    if len >= 4 {
        let mul = K2.wrapping_add(len64 * 2);
        let a = fetch32(s, 0);
        return hash_len16_mul(len64.wrapping_add(a << 3), fetch32(s, len - 4), mul);
    }
    if len > 0 {
        let a = u32::from(s[0]);
        let b = u32::from(s[len >> 1]);
        let c = u32::from(s[len - 1]);
        let y = a.wrapping_add(b << 8);
        let z = (len as u32).wrapping_add(c << 2);
        return shift_mix(u64::from(y).wrapping_mul(K2) ^ u64::from(z).wrapping_mul(K0))
            .wrapping_mul(K2);
    }
    K2
}

/// `HashLen17to32`.
pub(crate) fn hash_len17to32(s: &[u8]) -> u64 {
    let len = s.len();
    let mul = K2.wrapping_add(len as u64 * 2);
    let a = fetch64(s, 0).wrapping_mul(K1);
    let b = fetch64(s, 8);
    let c = fetch64(s, len - 8).wrapping_mul(mul);
    let d = fetch64(s, len - 16).wrapping_mul(K2);
    hash_len16_mul(
        a.wrapping_add(b)
            .rotate_right(43)
            .wrapping_add(c.rotate_right(30))
            .wrapping_add(d),
        a.wrapping_add(b.wrapping_add(K2).rotate_right(18))
            .wrapping_add(c),
        mul,
    )
}

/// `WeakHashLen32WithSeeds(w, x, y, z, a, b)`: a 16-byte hash of 48 bytes.
fn weak_hash_len32_with_seeds(w: u64, x: u64, y: u64, z: u64, a: u64, b: u64) -> (u64, u64) {
    let mut a = a.wrapping_add(w);
    let mut b = b.wrapping_add(a).wrapping_add(z).rotate_right(21);
    let c = a;
    a = a.wrapping_add(x).wrapping_add(y);
    b = b.wrapping_add(a.rotate_right(44));
    (a.wrapping_add(z), b.wrapping_add(c))
}

/// `WeakHashLen32WithSeeds(s, a, b)` over the 32 bytes at `offset`.
pub(crate) fn weak_hash_at(s: &[u8], offset: usize, a: u64, b: u64) -> (u64, u64) {
    weak_hash_len32_with_seeds(
        fetch64(s, offset),
        fetch64(s, offset + 8),
        fetch64(s, offset + 16),
        fetch64(s, offset + 24),
        a,
        b,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The empty input is `k2`, in both CityHash64 and FarmHash Fingerprint64.
    #[test]
    fn city_helpers_empty_input_is_k2() {
        assert_eq!(hash_len0to16(b""), K2);
        assert_eq!(K2, 0x9ae1_6a3b_2f90_404f);
    }

    /// `HashLen16(u, v)` is `Hash128to64` with `kMul`, written out.
    #[cfg(feature = "cityhash64")]
    #[test]
    fn cityhash64_hash_len16_is_hash128to64() {
        let (u, v) = (0x0123_4567_89ab_cdef_u64, 0xfedc_ba98_7654_3210_u64);
        let mut a = (u ^ v).wrapping_mul(K_MUL);
        a ^= a >> 47;
        let mut b = (v ^ a).wrapping_mul(K_MUL);
        b ^= b >> 47;
        assert_eq!(hash_len16(u, v), b.wrapping_mul(K_MUL));
    }

    /// The references' `Rotate` is a right rotation.
    #[test]
    fn city_helpers_weak_hash_rotates_right() {
        let (a, b) = weak_hash_len32_with_seeds(1, 2, 3, 4, 5, 6);
        let a1 = 5 + 1;
        let b1 = (6_u64 + a1 + 4).rotate_right(21);
        let a2 = a1 + 2 + 3;
        assert_eq!((a, b), (a2 + 4, b1.wrapping_add(a2.rotate_right(44)) + a1));
    }
}
