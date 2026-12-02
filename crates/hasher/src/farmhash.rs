//! FarmHash Fingerprint64 as Google FarmHash 1.1 defines it: the function
//! `util::Fingerprint64(const char* s, size_t len)` in `farmhash.cc` (MIT
//! licence), which is `farmhashna::Hash64(s, len)` in every build of the
//! reference, with no platform-dependent path and no debug tweak. There is no
//! other specification; the constants and steps below are those of that
//! file. It is not `farmhash::Hash64`, whose result may change between
//! FarmHash versions and platforms, nor the seeded `Hash64WithSeed(s)`. See
//! the implementation guide at repository path
//! `docs/farmhash-fingerprint64.md`.
//!
//! The helpers shared with CityHash64 (the primes, `HashLen0to16`,
//! `HashLen17to32`, `WeakHashLen32WithSeeds` and so on) are in `city.rs`.
//!
//! For inputs over 64 bytes the reference starts from constants and the
//! first 8 bytes, runs its loop over the first `(len - 1) / 64` 64-byte
//! chunks, then a final round over the last 64 bytes of the input, which
//! overlap the last chunk the loop read unless the length is a multiple of
//! 64. That is computed in one pass: the state holds back the most recent
//! chunk until more input proves it is not the last, and keeps the chunk
//! before it, so the last 64 bytes are always at hand. Inputs of at most
//! 64 bytes are finished from the held-back chunk alone. Only the length
//! modulo 64 enters the result, so nothing can overflow.

use crate::city::{
    K0, K1, K2, fetch64, hash_len0to16, hash_len16_mul, hash_len17to32, shift_mix, weak_hash_at,
};

/// The size of one chunk of the loop.
const CHUNK: usize = 64;

/// The constant `seed` of `farmhashna::Hash64`.
const SEED: u64 = 81;

/// The FarmHash Fingerprint64 state.
pub(crate) struct FarmHashFingerprint64 {
    /// `held[..CHUNK]` is the last chunk the loop consumed (meaningful once
    /// `started`), `held[CHUNK..CHUNK + pending]` the input after it, which
    /// the loop has not consumed: at most one chunk, held back until more
    /// input follows.
    held: [u8; 2 * CHUNK],
    /// The number of held-back bytes, 0 to 64.
    pending: usize,
    /// Whether the loop has consumed a chunk, so the input is over 64 bytes.
    started: bool,
    x: u64,
    y: u64,
    z: u64,
    v: (u64, u64),
    w: (u64, u64),
}

impl FarmHashFingerprint64 {
    /// The state for `Fingerprint64(s, len)`.
    pub(crate) fn new() -> Self {
        let y = SEED.wrapping_mul(K1).wrapping_add(113);
        Self {
            held: [0; 2 * CHUNK],
            pending: 0,
            started: false,
            // `x = x * k2 + Fetch(s)` is completed by the first chunk.
            x: SEED.wrapping_mul(K2),
            y,
            z: shift_mix(y.wrapping_mul(K2).wrapping_add(113)).wrapping_mul(K2),
            v: (0, 0),
            w: (0, 0),
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.pending == CHUNK {
                // More input follows, so the held-back chunk is not the last
                // 1 to 64 bytes: the loop consumes it.
                let chunk: [u8; CHUNK] = self.held[CHUNK..].try_into().expect("one chunk");
                self.round(&chunk);
                self.held[..CHUNK].copy_from_slice(&chunk);
                self.pending = 0;
                // Then every chunk of this update that more input follows.
                let mut last = None;
                while bytes.len() > CHUNK {
                    let (chunk, rest) = bytes.split_at(CHUNK);
                    self.round(chunk);
                    last = Some(chunk);
                    bytes = rest;
                }
                if let Some(chunk) = last {
                    self.held[..CHUNK].copy_from_slice(chunk);
                }
            }
            let take = bytes.len().min(CHUNK - self.pending);
            self.held[CHUNK + self.pending..CHUNK + self.pending + take]
                .copy_from_slice(&bytes[..take]);
            self.pending += take;
            bytes = &bytes[take..];
        }
    }

    /// One iteration of the `do { ... } while (s != end)` loop over the
    /// 64-byte chunk `s`.
    fn round(&mut self, s: &[u8]) {
        if !self.started {
            self.x = self.x.wrapping_add(fetch64(s, 0));
            self.started = true;
        }
        let (mut x, mut y, mut z, mut v, mut w) = (self.x, self.y, self.z, self.v, self.w);
        x = x
            .wrapping_add(y)
            .wrapping_add(v.0)
            .wrapping_add(fetch64(s, 8))
            .rotate_right(37)
            .wrapping_mul(K1);
        y = y
            .wrapping_add(v.1)
            .wrapping_add(fetch64(s, 48))
            .rotate_right(42)
            .wrapping_mul(K1);
        x ^= w.1;
        y = y.wrapping_add(v.0).wrapping_add(fetch64(s, 40));
        z = z.wrapping_add(w.0).rotate_right(33).wrapping_mul(K1);
        v = weak_hash_at(s, 0, v.1.wrapping_mul(K1), x.wrapping_add(w.0));
        w = weak_hash_at(s, 32, z.wrapping_add(w.1), y.wrapping_add(fetch64(s, 16)));
        // `std::swap(z, x)`.
        (self.x, self.y, self.z, self.v, self.w) = (z, y, x, v, w);
    }

    /// The 64-bit result; `lib.rs` writes it big-endian, as for XXH64.
    pub(crate) fn finalize(self) -> u64 {
        let tail = &self.held[CHUNK..CHUNK + self.pending];
        if !self.started {
            // The whole input, 0 to 64 bytes.
            return match tail.len() {
                0..=16 => hash_len0to16(tail),
                17..=32 => hash_len17to32(tail),
                _ => hash_len33to64(tail),
            };
        }
        // The input is over 64 bytes, and `pending` (1 to 64) is its length
        // modulo 64, with 64 for a multiple: `(len - 1) & 63` is
        // `pending - 1`, and the last 64 bytes, `last64`, end the held bytes.
        let s = &self.held[self.pending..self.pending + CHUNK];
        let (mut x, mut y, mut z, mut v, mut w) = (self.x, self.y, self.z, self.v, self.w);
        let mul = K1.wrapping_add((z & 0xff) << 1);
        w.0 = w.0.wrapping_add(self.pending as u64 - 1);
        v.0 = v.0.wrapping_add(w.0);
        w.0 = w.0.wrapping_add(v.0);
        x = x
            .wrapping_add(y)
            .wrapping_add(v.0)
            .wrapping_add(fetch64(s, 8))
            .rotate_right(37)
            .wrapping_mul(mul);
        y = y
            .wrapping_add(v.1)
            .wrapping_add(fetch64(s, 48))
            .rotate_right(42)
            .wrapping_mul(mul);
        x ^= w.1.wrapping_mul(9);
        y = y
            .wrapping_add(v.0.wrapping_mul(9))
            .wrapping_add(fetch64(s, 40));
        z = z.wrapping_add(w.0).rotate_right(33).wrapping_mul(mul);
        v = weak_hash_at(s, 0, v.1.wrapping_mul(mul), x.wrapping_add(w.0));
        w = weak_hash_at(s, 32, z.wrapping_add(w.1), y.wrapping_add(fetch64(s, 16)));
        std::mem::swap(&mut z, &mut x);
        hash_len16_mul(
            hash_len16_mul(v.0, w.0, mul)
                .wrapping_add(shift_mix(y).wrapping_mul(K0))
                .wrapping_add(z),
            hash_len16_mul(v.1, w.1, mul).wrapping_add(x),
            mul,
        )
    }
}

/// `farmhashna::HashLen33to64`, which differs from CityHash64's.
fn hash_len33to64(s: &[u8]) -> u64 {
    let len = s.len();
    let mul = K2.wrapping_add(len as u64 * 2);
    let a = fetch64(s, 0).wrapping_mul(K2);
    let b = fetch64(s, 8);
    let c = fetch64(s, len - 8).wrapping_mul(mul);
    let d = fetch64(s, len - 16).wrapping_mul(K2);
    let y = a
        .wrapping_add(b)
        .rotate_right(43)
        .wrapping_add(c.rotate_right(30))
        .wrapping_add(d);
    let z = hash_len16_mul(
        y,
        a.wrapping_add(b.wrapping_add(K2).rotate_right(18))
            .wrapping_add(c),
        mul,
    );
    let e = fetch64(s, 16).wrapping_mul(mul);
    let f = fetch64(s, 24);
    let g = y.wrapping_add(fetch64(s, len - 32)).wrapping_mul(mul);
    let h = z.wrapping_add(fetch64(s, len - 24)).wrapping_mul(mul);
    hash_len16_mul(
        e.wrapping_add(f)
            .rotate_right(43)
            .wrapping_add(g.rotate_right(30))
            .wrapping_add(h),
        e.wrapping_add(f.wrapping_add(a).rotate_right(18))
            .wrapping_add(g),
        mul,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `farmhashna::Hash64` over a whole input, written as the reference
    /// writes it, with `end` and `last64` as offsets: the reference the
    /// streaming state is checked against.
    fn hash64(s: &[u8]) -> u64 {
        let len = s.len();
        if len <= 64 {
            let mut state = FarmHashFingerprint64::new();
            state.update(s);
            return state.finalize();
        }
        let mut state = FarmHashFingerprint64::new();
        state.x = state.x.wrapping_add(fetch64(s, 0));
        state.started = true;
        let end = ((len - 1) / 64) * 64;
        let last64 = end + ((len - 1) & 63) - 63;
        assert_eq!(last64, len - 64);
        let mut offset = 0;
        loop {
            state.round(&s[offset..offset + 64]);
            offset += 64;
            if offset == end {
                break;
            }
        }
        // `finalize` reads the last 64 bytes from `held[pending..]`.
        state.pending = ((len - 1) & 63) + 1;
        state.held[state.pending..state.pending + 64].copy_from_slice(&s[last64..]);
        state.finalize()
    }

    #[test]
    fn farmhash_fingerprint64_empty_input_is_k2() {
        assert_eq!(FarmHashFingerprint64::new().finalize(), K2);
    }

    /// Every split of inputs around the chunk edges gives the same result as
    /// the whole-input form.
    #[test]
    fn farmhash_fingerprint64_streaming_matches_the_whole_input_form() {
        let input = (0..400u32).map(|i| (i * 7 + 3) as u8).collect::<Vec<_>>();
        for len in [
            0, 1, 16, 17, 32, 33, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255, 256, 257, 400,
        ] {
            let expected = hash64(&input[..len]);
            for split in 0..=len {
                let mut state = FarmHashFingerprint64::new();
                state.update(&input[..split]);
                state.update(&input[split..len]);
                assert_eq!(state.finalize(), expected, "length {len}, split {split}");
            }
            let mut state = FarmHashFingerprint64::new();
            for byte in input[..len].chunks(1) {
                state.update(byte);
            }
            assert_eq!(state.finalize(), expected, "length {len}, bytes");
        }
    }
}
