//! Adler-32, the checksum of the zlib stream trailer, as defined in section
//! 2.2 and section 8.2 of RFC 1950. See `docs/adler32.md`.

/// The largest prime smaller than 65536.
const MODULUS: u32 = 65521;

/// The longest run of bytes added before both sums are reduced again.
///
/// At the start of a run both sums are below `MODULUS`. After `n` bytes of at
/// most 255 each, `s1 <= (MODULUS - 1) + 255 * n` and
/// `s2 <= (MODULUS - 1) + n * (MODULUS - 1) + 255 * n * (n + 1) / 2`, the
/// bound zlib uses for its `NMAX`. 5552 is the largest `n` for which that
/// stays within `u32::MAX`, so no addition in a run can overflow. A unit test
/// checks both sides of the bound.
const MAX_RUN: usize = 5552;

pub(crate) struct Adler32 {
    s1: u32,
    s2: u32,
}

impl Adler32 {
    pub(crate) fn new() -> Self {
        Self { s1: 1, s2: 0 }
    }
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        for run in bytes.chunks(MAX_RUN) {
            for &byte in run {
                self.s1 += u32::from(byte);
                self.s2 += self.s1;
            }
            self.s1 %= MODULUS;
            self.s2 %= MODULUS;
        }
    }
    pub(crate) fn finalize(self) -> u32 {
        (self.s2 << 16) | self.s1
    }
    /// The sums `(a, b)` that `bytes` give from sums of zero, both reduced
    /// modulo `MODULUS`: the part of a block that does not depend on the sums
    /// before it.
    pub(crate) fn partial(bytes: &[u8]) -> (u32, u32) {
        let mut sums = Self { s1: 0, s2: 0 };
        sums.update(bytes);
        (sums.s1, sums.s2)
    }
    /// Advances the sums past a block of `len` bytes whose `partial` is
    /// `(a, b)`: every byte of the block adds the old `s1` to `s2` once.
    pub(crate) fn combine(&mut self, (a, b): (u32, u32), len: u64) {
        let modulus = u64::from(MODULUS);
        // Each term is below 2^32, so the sum cannot overflow a u64.
        let s2 = u64::from(self.s2) + (len % modulus) * u64::from(self.s1) + u64::from(b);
        self.s2 = (s2 % modulus) as u32;
        self.s1 = ((u64::from(self.s1) + u64::from(a)) % modulus) as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::{Adler32, MAX_RUN, MODULUS};

    /// The worst-case `s2` after `n` bytes of 0xff from sums of `MODULUS - 1`.
    fn worst_s2(n: u64) -> u64 {
        let m = u64::from(MODULUS - 1);
        m + n * m + 255 * n * (n + 1) / 2
    }

    #[test]
    fn max_run_is_the_largest_length_that_cannot_overflow() {
        let max = MAX_RUN as u64;
        assert!(worst_s2(max) <= u64::from(u32::MAX));
        assert!(worst_s2(max + 1) > u64::from(u32::MAX));
    }

    #[test]
    fn worst_case_run_from_maximal_sums_does_not_overflow() {
        let mut state = Adler32 {
            s1: MODULUS - 1,
            s2: MODULUS - 1,
        };
        state.update(&[0xff; MAX_RUN]);
        assert!(state.s1 < MODULUS && state.s2 < MODULUS);
    }

    fn sequential(bytes: &[u8]) -> u32 {
        let mut state = Adler32::new();
        state.update(bytes);
        state.finalize()
    }

    #[test]
    fn combine_equals_sequential_update() {
        let input: Vec<u8> = (0..20_000u32)
            .map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let ff = vec![0xff; 20_000];
        for input in [&input, &ff] {
            for len in [0, 1, 100, 5552, 5553, 20_000] {
                let input = &input[..len];
                let want = sequential(input);
                for split in [0, 1, 7, 5551, 5552, 5553, 6000, 19_999, 20_000] {
                    let Some((head, tail)) = input.split_at_checked(split) else {
                        continue;
                    };
                    let mut state = Adler32::new();
                    state.update(head);
                    state.combine(Adler32::partial(tail), tail.len() as u64);
                    assert_eq!(state.finalize(), want, "len {len}, split {split}");
                }
                // Many blocks of one size, combined in order.
                for block in [1, 7, 1000, 5552, 65_521] {
                    let mut state = Adler32::new();
                    for piece in input.chunks(block) {
                        state.combine(Adler32::partial(piece), piece.len() as u64);
                    }
                    assert_eq!(state.finalize(), want, "len {len}, block {block}");
                }
            }
        }
    }

    #[test]
    fn combine_from_maximal_sums_and_huge_lengths_does_not_overflow() {
        let mut state = Adler32 {
            s1: MODULUS - 1,
            s2: MODULUS - 1,
        };
        state.combine((MODULUS - 1, MODULUS - 1), u64::MAX);
        assert!(state.s1 < MODULUS && state.s2 < MODULUS);
        // A block of zeros adds `len * s1` to `s2`: 65,521 of them add nothing.
        let mut state = Adler32 { s1: 5, s2: 9 };
        state.combine(Adler32::partial(&[0; 10]), u64::from(MODULUS) + 10);
        let mut reference = Adler32 { s1: 5, s2: 9 };
        reference.update(&[0; 10]);
        assert_eq!((state.s1, state.s2), (reference.s1, reference.s2));
    }
}
