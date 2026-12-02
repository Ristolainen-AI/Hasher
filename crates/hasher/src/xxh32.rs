//! XXH32 as specified in the xxHash fast digest algorithm specification, section
//! "XXH32 Algorithm Description", with any 32-bit seed.
//! See the implementation guide at repository path `docs/xxh32.md`.

const STRIPE_LEN: usize = 16;

const PRIME32_1: u32 = 0x9E37_79B1;
const PRIME32_2: u32 = 0x85EB_CA77;
const PRIME32_3: u32 = 0xC2B2_AE3D;
const PRIME32_4: u32 = 0x27D4_EB2F;
const PRIME32_5: u32 = 0x1656_67B1;

pub(crate) struct Xxh32 {
    seed: u32,
    accumulators: [u32; 4],
    pending: [u8; STRIPE_LEN],
    pending_len: usize,
    /// The input length modulo 2^32, the only form in which step 4 uses it.
    total_len: u32,
    /// Whether at least one stripe has been processed, which a wrapped
    /// `total_len` cannot tell.
    large: bool,
}

impl Xxh32 {
    /// The state for `XXH32(input, seed)`.
    pub(crate) fn new(seed: u32) -> Self {
        Self {
            seed,
            // Step 1.
            accumulators: [
                seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2),
                seed.wrapping_add(PRIME32_2),
                seed,
                seed.wrapping_sub(PRIME32_1),
            ],
            pending: [0; STRIPE_LEN],
            pending_len: 0,
            total_len: 0,
            large: false,
        }
    }

    /// Never fails: the specification adds only the low 32 bits of the
    /// length (step 4), so no counter has a limit.
    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        // Truncation is the specification's `(u32)inputLength`.
        self.total_len = self.total_len.wrapping_add(bytes.len() as u32);

        if self.pending_len != 0 {
            let consumed = bytes.len().min(STRIPE_LEN - self.pending_len);
            self.pending[self.pending_len..self.pending_len + consumed]
                .copy_from_slice(&bytes[..consumed]);
            self.pending_len += consumed;
            if self.pending_len < STRIPE_LEN {
                return;
            }
            process_stripe(&mut self.accumulators, &self.pending);
            self.large = true;
            self.pending_len = 0;
            bytes = &bytes[consumed..];
        }

        let mut stripes = bytes.chunks_exact(STRIPE_LEN);
        for stripe in &mut stripes {
            process_stripe(
                &mut self.accumulators,
                stripe.try_into().expect("one XXH32 stripe"),
            );
            self.large = true;
        }
        let tail = stripes.remainder();
        self.pending[..tail.len()].copy_from_slice(tail);
        self.pending_len = tail.len();
    }

    pub(crate) fn finalize(self) -> u32 {
        let mut acc = if self.large {
            // Step 3.
            let [acc1, acc2, acc3, acc4] = self.accumulators;
            acc1.rotate_left(1)
                .wrapping_add(acc2.rotate_left(7))
                .wrapping_add(acc3.rotate_left(12))
                .wrapping_add(acc4.rotate_left(18))
        } else {
            // The special case of step 1 for inputs shorter than one stripe.
            self.seed.wrapping_add(PRIME32_5)
        };

        // Step 4.
        acc = acc.wrapping_add(self.total_len);

        // Step 5.
        let mut remaining = &self.pending[..self.pending_len];
        while let Some((lane, rest)) = remaining.split_first_chunk::<4>() {
            acc = acc.wrapping_add(u32::from_le_bytes(*lane).wrapping_mul(PRIME32_3));
            acc = acc.rotate_left(17).wrapping_mul(PRIME32_4);
            remaining = rest;
        }
        for &byte in remaining {
            acc = acc.wrapping_add(u32::from(byte).wrapping_mul(PRIME32_5));
            acc = acc.rotate_left(11).wrapping_mul(PRIME32_1);
        }

        // Step 6.
        acc ^= acc >> 15;
        acc = acc.wrapping_mul(PRIME32_2);
        acc ^= acc >> 13;
        acc = acc.wrapping_mul(PRIME32_3);
        acc ^= acc >> 16;
        acc
    }
}

/// Step 2: one round per lane, each lane read little-endian.
fn process_stripe(accumulators: &mut [u32; 4], stripe: &[u8; STRIPE_LEN]) {
    for (accumulator, lane) in accumulators.iter_mut().zip(stripe.chunks_exact(4)) {
        let lane = u32::from_le_bytes(lane.try_into().expect("one XXH32 lane"));
        *accumulator = accumulator
            .wrapping_add(lane.wrapping_mul(PRIME32_2))
            .rotate_left(13)
            .wrapping_mul(PRIME32_1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The length enters step 4 modulo 2^32, and a wrapped length does not
    /// turn a large input back into a small one.
    #[test]
    fn the_length_wraps_and_the_large_flag_stays() {
        let mut xxh = Xxh32::new(0);
        xxh.update(&[0; STRIPE_LEN]);
        xxh.total_len = u32::MAX;
        xxh.update(b"ab");
        assert_eq!(xxh.total_len, 1);
        assert!(xxh.large);
        assert_eq!(xxh.pending_len, 2);
    }
}
