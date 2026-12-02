//! XXH64 as specified in the xxHash fast digest algorithm specification, section
//! "XXH64 Algorithm Description", with any 64-bit seed.
//! See the implementation guide at repository path `docs/xxh64.md`.

use crate::UpdateError;

const STRIPE_LEN: usize = 32;

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

pub(crate) struct Xxh64 {
    seed: u64,
    accumulators: [u64; 4],
    pending: [u8; STRIPE_LEN],
    pending_len: usize,
    total_len: u64,
}

impl Xxh64 {
    /// The state for `XXH64(input, seed)`.
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            seed,
            // Step 1.
            accumulators: [
                seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2),
                seed.wrapping_add(PRIME64_2),
                seed,
                seed.wrapping_sub(PRIME64_1),
            ],
            pending: [0; STRIPE_LEN],
            pending_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(bytes.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.total_len = self
            .total_len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;

        if self.pending_len != 0 {
            let consumed = bytes.len().min(STRIPE_LEN - self.pending_len);
            self.pending[self.pending_len..self.pending_len + consumed]
                .copy_from_slice(&bytes[..consumed]);
            self.pending_len += consumed;
            if self.pending_len < STRIPE_LEN {
                return Ok(());
            }
            process_stripe(&mut self.accumulators, &self.pending);
            self.pending_len = 0;
            bytes = &bytes[consumed..];
        }

        let mut stripes = bytes.chunks_exact(STRIPE_LEN);
        for stripe in &mut stripes {
            process_stripe(
                &mut self.accumulators,
                stripe.try_into().expect("one XXH64 stripe"),
            );
        }
        let tail = stripes.remainder();
        self.pending[..tail.len()].copy_from_slice(tail);
        self.pending_len = tail.len();
        Ok(())
    }

    pub(crate) fn finalize(self) -> u64 {
        // At least one full stripe was processed exactly when the total length reaches one stripe.
        let mut acc = if self.total_len >= STRIPE_LEN as u64 {
            // Step 3.
            let [acc1, acc2, acc3, acc4] = self.accumulators;
            let mut acc = acc1
                .rotate_left(1)
                .wrapping_add(acc2.rotate_left(7))
                .wrapping_add(acc3.rotate_left(12))
                .wrapping_add(acc4.rotate_left(18));
            for accumulator in self.accumulators {
                acc = merge_accumulator(acc, accumulator);
            }
            acc
        } else {
            self.seed.wrapping_add(PRIME64_5)
        };

        // Step 4.
        acc = acc.wrapping_add(self.total_len);

        // Step 5.
        let mut remaining = &self.pending[..self.pending_len];
        while let Some((lane, rest)) = remaining.split_first_chunk::<8>() {
            acc ^= round(0, u64::from_le_bytes(*lane));
            acc = acc
                .rotate_left(27)
                .wrapping_mul(PRIME64_1)
                .wrapping_add(PRIME64_4);
            remaining = rest;
        }
        if let Some((lane, rest)) = remaining.split_first_chunk::<4>() {
            acc ^= u64::from(u32::from_le_bytes(*lane)).wrapping_mul(PRIME64_1);
            acc = acc
                .rotate_left(23)
                .wrapping_mul(PRIME64_2)
                .wrapping_add(PRIME64_3);
            remaining = rest;
        }
        for &byte in remaining {
            acc ^= u64::from(byte).wrapping_mul(PRIME64_5);
            acc = acc.rotate_left(11).wrapping_mul(PRIME64_1);
        }

        // Step 6.
        acc ^= acc >> 33;
        acc = acc.wrapping_mul(PRIME64_2);
        acc ^= acc >> 29;
        acc = acc.wrapping_mul(PRIME64_3);
        acc ^= acc >> 32;
        acc
    }
}

/// Step 2: one round per lane, each lane read little-endian.
fn process_stripe(accumulators: &mut [u64; 4], stripe: &[u8; STRIPE_LEN]) {
    for (accumulator, lane) in accumulators.iter_mut().zip(stripe.chunks_exact(8)) {
        let lane = u64::from_le_bytes(lane.try_into().expect("one XXH64 lane"));
        *accumulator = round(*accumulator, lane);
    }
}

fn round(acc: u64, lane: u64) -> u64 {
    acc.wrapping_add(lane.wrapping_mul(PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(PRIME64_1)
}

fn merge_accumulator(acc: u64, accumulator: u64) -> u64 {
    (acc ^ round(0, accumulator))
        .wrapping_mul(PRIME64_1)
        .wrapping_add(PRIME64_4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_unrepresentable_length_without_updating_state() {
        let mut xxh = Xxh64::new(0);
        xxh.total_len = u64::MAX - 1;
        assert_eq!(xxh.update(b"a"), Ok(()));
        assert_eq!(xxh.total_len, u64::MAX);
        let accumulators = xxh.accumulators;
        assert_eq!(xxh.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(xxh.total_len, u64::MAX);
        assert_eq!(xxh.accumulators, accumulators);
        assert_eq!(xxh.pending_len, 1);
        assert_eq!(&xxh.pending[..2], &[b'a', 0]);
    }
}
