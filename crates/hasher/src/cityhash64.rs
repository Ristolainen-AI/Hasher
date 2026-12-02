//! CityHash64 as Google's CityHash v1.1.1 defines it: the function
//! `CityHash64(const char *s, size_t len)` in `city.cc` (MIT licence). There
//! is no other specification; the constants and steps below are those of
//! that file, and, when a seed is given, `CityHash64WithSeed(s, len, seed)`,
//! which is `CityHash64WithSeeds(s, len, k2, seed)` =
//! `HashLen16(CityHash64(s, len) - k2, seed)`, or, when `seed0` is given as
//! well, the two-seed `CityHash64WithSeeds(s, len, seed0, seed)`. It is not
//! `CityHash32`, `CityHash128` or the CRC-based variants, and not the pre-1.1
//! CityHash, whose results differ. See the implementation guide at repository path
//! `docs/cityhash64.md`.
//!
//! For inputs over 64 bytes the state is initialised from the last 64 bytes
//! and the length before the first block is read, so nothing can be hashed
//! before the input ends: the input is buffered whole (`buffered.rs`, at
//! most [`INPUT_MAX`] = 4 GiB) and hashed in `finalize`. The helpers it shares with FarmHash
//! Fingerprint64 are in `city.rs`.

use crate::UpdateError;
use crate::buffered::Buffered;
use crate::city::{
    K1, K2, fetch64, hash_len0to16, hash_len16, hash_len17to32, shift_mix, weak_hash_at,
};

/// The most bytes `CityHash64` accepts: 4 GiB (2^32 bytes). The reference
/// takes a `size_t` length, so this is Hasher's memory cap, not a limit of
/// the algorithm. On a 32-bit target the buffer stops at 2^31 - 1 bytes, the
/// most a `Vec` can hold (`buffered.rs:effective_limit`).
pub(crate) const INPUT_MAX: u64 = 1 << 32;

/// The CityHash64 state: the whole input, and the seeds `(seed0, seed1)`
/// of `CityHash64WithSeeds` if a seed was given.
pub(crate) struct CityHash64 {
    input: Buffered,
    seeds: Option<(u64, u64)>,
}

impl CityHash64 {
    /// The state for `CityHash64(s, len)` without a seed, for
    /// `CityHash64WithSeed(s, len, seed)` with one, and for
    /// `CityHash64WithSeeds(s, len, seed0, seed)` with both. Seed 0 is a seed:
    /// `CityHash64WithSeed(s, len, 0)` is not `CityHash64(s, len)`. `seed0`
    /// without `seed` is rejected in `lib.rs` before this is called; here it
    /// would be ignored.
    pub(crate) fn new(seed: Option<u64>, seed0: Option<u64>) -> Self {
        Self {
            input: Buffered::new(),
            seeds: seed.map(|seed1| (seed0.unwrap_or(K2), seed1)),
        }
    }

    /// Appends to the buffered input. Fails, leaving the state unchanged,
    /// with [`UpdateError::InputTooLong`] once the input would exceed
    /// [`INPUT_MAX`] (4 GiB), and with [`UpdateError::OutOfMemory`] when its
    /// memory cannot be allocated.
    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        self.input.update(bytes, INPUT_MAX)
    }

    /// The 64-bit result; `lib.rs` writes it big-endian, as for XXH64.
    /// The seeds are applied here, to the unseeded result.
    pub(crate) fn finalize(self) -> u64 {
        let hash = city_hash64(self.input.as_slice());
        match self.seeds {
            None => hash,
            Some((seed0, seed1)) => with_seeds(hash, seed0, seed1),
        }
    }
}

/// `CityHash64WithSeeds(s, len, seed0, seed1)` given `hash` =
/// `CityHash64(s, len)`: `HashLen16(hash - seed0, seed1)`.
/// `CityHash64WithSeed(s, len, seed)` is this with `seed0 = k2`.
fn with_seeds(hash: u64, seed0: u64, seed1: u64) -> u64 {
    hash_len16(hash.wrapping_sub(seed0), seed1)
}

/// `HashLen33to64`.
fn hash_len33to64(s: &[u8]) -> u64 {
    let len = s.len();
    let mul = K2.wrapping_add(len as u64 * 2);
    let mut a = fetch64(s, 0).wrapping_mul(K2);
    let mut b = fetch64(s, 8);
    let c = fetch64(s, len - 24);
    let d = fetch64(s, len - 32);
    let e = fetch64(s, 16).wrapping_mul(K2);
    let f = fetch64(s, 24).wrapping_mul(9);
    let g = fetch64(s, len - 8);
    let h = fetch64(s, len - 16).wrapping_mul(mul);
    let u = a
        .wrapping_add(g)
        .rotate_right(43)
        .wrapping_add(b.rotate_right(30).wrapping_add(c).wrapping_mul(9));
    let v = (a.wrapping_add(g) ^ d).wrapping_add(f).wrapping_add(1);
    let w = u
        .wrapping_add(v)
        .wrapping_mul(mul)
        .swap_bytes()
        .wrapping_add(h);
    let x = e.wrapping_add(f).rotate_right(42).wrapping_add(c);
    let y = v
        .wrapping_add(w)
        .wrapping_mul(mul)
        .swap_bytes()
        .wrapping_add(g)
        .wrapping_mul(mul);
    let z = e.wrapping_add(f).wrapping_add(c);
    a = x
        .wrapping_add(z)
        .wrapping_mul(mul)
        .wrapping_add(y)
        .swap_bytes()
        .wrapping_add(b);
    b = shift_mix(
        z.wrapping_add(a)
            .wrapping_mul(mul)
            .wrapping_add(d)
            .wrapping_add(h),
    )
    .wrapping_mul(mul);
    b.wrapping_add(x)
}

/// `CityHash64(s, len)` over the whole input.
fn city_hash64(s: &[u8]) -> u64 {
    let len = s.len();
    if len <= 16 {
        return hash_len0to16(s);
    }
    if len <= 32 {
        return hash_len17to32(s);
    }
    if len <= 64 {
        return hash_len33to64(s);
    }
    // For strings over 64 bytes the end is hashed first, and the loop keeps
    // 56 bytes of state: v, w, x, y and z.
    let len64 = len as u64;
    let mut x = fetch64(s, len - 40);
    let mut y = fetch64(s, len - 16).wrapping_add(fetch64(s, len - 56));
    let mut z = hash_len16(
        fetch64(s, len - 48).wrapping_add(len64),
        fetch64(s, len - 24),
    );
    let mut v = weak_hash_at(s, len - 64, len64, z);
    let mut w = weak_hash_at(s, len - 32, y.wrapping_add(K1), x);
    x = x.wrapping_mul(K1).wrapping_add(fetch64(s, 0));
    // `len = (len - 1) & ~63`: the 64-byte blocks before the last, partial
    // or whole, 64 bytes; the loop runs at least once.
    let blocks = (len - 1) / 64;
    for block in 0..blocks {
        let o = block * 64;
        x = x
            .wrapping_add(y)
            .wrapping_add(v.0)
            .wrapping_add(fetch64(s, o + 8))
            .rotate_right(37)
            .wrapping_mul(K1);
        y = y
            .wrapping_add(v.1)
            .wrapping_add(fetch64(s, o + 48))
            .rotate_right(42)
            .wrapping_mul(K1);
        x ^= w.1;
        y = y.wrapping_add(v.0).wrapping_add(fetch64(s, o + 40));
        z = z.wrapping_add(w.0).rotate_right(33).wrapping_mul(K1);
        v = weak_hash_at(s, o, v.1.wrapping_mul(K1), x.wrapping_add(w.0));
        w = weak_hash_at(
            s,
            o + 32,
            z.wrapping_add(w.1),
            y.wrapping_add(fetch64(s, o + 16)),
        );
        std::mem::swap(&mut z, &mut x);
    }
    hash_len16(
        hash_len16(v.0, w.0)
            .wrapping_add(shift_mix(y).wrapping_mul(K1))
            .wrapping_add(z),
        hash_len16(v.1, w.1).wrapping_add(x),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limit is 4 GiB; on a 32-bit target the buffer stops at
    /// 2^31 - 1 bytes, the most a `Vec` holds there.
    #[test]
    fn cityhash64_input_max_is_four_gibibytes() {
        assert_eq!(INPUT_MAX, 4_294_967_296);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(crate::buffered::effective_limit(INPUT_MAX), INPUT_MAX);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(crate::buffered::effective_limit(INPUT_MAX), (1 << 31) - 1);
    }

    /// The empty input is `k2`, the first value of `city-test.cc`'s table.
    #[test]
    fn cityhash64_empty_input_is_k2() {
        assert_eq!(city_hash64(b""), K2);
        assert_eq!(K2, 0x9ae1_6a3b_2f90_404f);
    }

    /// The state buffers every update and hashes the whole input once.
    #[test]
    fn cityhash64_state_hashes_the_concatenated_updates() {
        let input = (0..200u8).collect::<Vec<_>>();
        let mut state = CityHash64::new(None, None);
        for piece in input.chunks(7) {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize(), city_hash64(&input));
    }

    /// With a seed, `finalize` is `HashLen16(CityHash64 - k2, seed)`, seed 0
    /// included, and differs from the unseeded result. This restates the
    /// code's own formula; the independent check is the `CityHash64WithSeed`
    /// column of `city-test.cc` in `tests/public_cityhash64.rs`.
    #[test]
    fn cityhash64_seed_is_applied_in_finalize() {
        let input = (0..100u8).collect::<Vec<_>>();
        for seed in [0, 1, 1_234_567, u64::MAX] {
            let mut state = CityHash64::new(Some(seed), None);
            state.update(&input).unwrap();
            let expected = hash_len16(city_hash64(&input).wrapping_sub(K2), seed);
            assert_eq!(state.finalize(), expected, "seed {seed}");
            assert_ne!(expected, city_hash64(&input), "seed {seed}");
        }
    }

    /// With both seeds, `finalize` is `HashLen16(CityHash64 - seed0, seed)`,
    /// and `seed0 = k2` is the one-seed result. This restates the code's own
    /// formula; the independent check is the `CityHash64WithSeeds` column of
    /// `city-test.cc` in `tests/public_cityhash64.rs`.
    #[test]
    fn cityhash64_seed0_is_applied_in_finalize() {
        let input = (0..100u8).collect::<Vec<_>>();
        for (seed0, seed) in [(0, 0), (1_234_567, crate::city::K0), (u64::MAX, 1), (K2, 5)] {
            let mut state = CityHash64::new(Some(seed), Some(seed0));
            state.update(&input).unwrap();
            let expected = hash_len16(city_hash64(&input).wrapping_sub(seed0), seed);
            assert_eq!(state.finalize(), expected, "seed0 {seed0}, seed {seed}");
        }
        let mut one_seed = CityHash64::new(Some(7), None);
        let mut two_seeds = CityHash64::new(Some(7), Some(K2));
        one_seed.update(&input).unwrap();
        two_seeds.update(&input).unwrap();
        assert_eq!(one_seed.finalize(), two_seeds.finalize());
    }
}
