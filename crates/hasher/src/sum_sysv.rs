//! The System V `sum` checksum, the 16-bit folded byte sum of the System V
//! Release 4 `sum` utility that GNU coreutils prints with `sum -s` and
//! `cksum -a sysv`, and FreeBSD and macOS with `cksum -o 2`. See
//! `docs/sum-sysv.md`.

pub(crate) struct SumSysv {
    /// The sum of all input bytes modulo 2^32, as GNU coreutils keeps it in
    /// an `unsigned int` and FreeBSD in a `uint32_t`.
    sum: u32,
}

impl SumSysv {
    pub(crate) fn new() -> Self {
        Self { sum: 0 }
    }
    /// Adds every byte to the sum, wrapping modulo 2^32 as the reference
    /// implementations do. The state is that sum alone, with no byte counter,
    /// so there is no length limit.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.sum = bytes
            .iter()
            .fold(self.sum, |sum, &byte| sum.wrapping_add(u32::from(byte)));
    }
    /// Folds the 32-bit sum into 16 bits twice:
    /// `r = (s & 0xffff) + (s >> 16)`, then `(r & 0xffff) + (r >> 16)`.
    pub(crate) fn finalize(self) -> u16 {
        fold(self.sum)
    }
}

fn fold(sum: u32) -> u16 {
    // At most 0xffff + 0xffff = 0x1fffe, so the second fold is at most
    // 0xfffe + 1 and fits in 16 bits.
    let r = (sum & 0xffff) + (sum >> 16);
    ((r & 0xffff) + (r >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::{SumSysv, fold};

    /// The final step as GNU coreutils `src/sum.c` writes it, in 64-bit
    /// arithmetic so that nothing in the check itself can overflow.
    fn reference_fold(s: u64) -> u64 {
        let r = (s & 0xffff) + ((s & 0xffff_ffff) >> 16);
        (r & 0xffff) + (r >> 16)
    }

    #[test]
    fn fold_matches_the_reference_at_the_edges() {
        let mut values = vec![0, 1, 0xfffe, 0xffff, 0x1_0000, 0x1_0001, 0xffff_0000];
        values.extend((0..=u32::MAX).step_by(65_537).take(70_000));
        values.extend((0..=0x2_0000).map(|offset| u32::MAX - offset));
        for sum in values {
            assert_eq!(
                u64::from(fold(sum)),
                reference_fold(u64::from(sum)),
                "{sum:#x}"
            );
        }
        assert_eq!(fold(u32::MAX), 0xffff);
        assert_eq!(fold(0), 0);
    }

    #[test]
    fn the_sum_wraps_modulo_two_to_the_32() {
        let mut state = SumSysv {
            sum: u32::MAX - 0xfe,
        };
        state.update(&[0xff, 0xff]);
        // u32::MAX - 0xfe + 0x1fe = 2^32 + 0xff, which wraps to 0xff.
        assert_eq!(state.sum, 0xff);
        assert_eq!(state.finalize(), 0x00ff);
        // The reference reduces the sum modulo 2^32 before folding, so a sum
        // that is a multiple of 2^32 folds to zero.
        assert_eq!(reference_fold(1 << 32), 0);
    }

    #[test]
    fn chunked_updates_equal_one_update() {
        let input = (0..10_000_u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect::<Vec<_>>();
        let mut whole = SumSysv::new();
        whole.update(&input);
        let sum = input.iter().map(|&byte| u64::from(byte)).sum::<u64>();
        assert_eq!(whole.sum, sum as u32);
        let expected = whole.finalize();
        assert_eq!(u64::from(expected), reference_fold(sum));
        for chunk in [1, 2, 3, 15, 16, 17, 4096] {
            let mut state = SumSysv::new();
            for piece in input.chunks(chunk) {
                state.update(piece);
            }
            assert_eq!(state.finalize(), expected, "chunks of {chunk}");
        }
    }
}
