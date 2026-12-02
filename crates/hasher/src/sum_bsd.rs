//! The BSD `sum` checksum, the 16-bit rotate-and-add checksum of the 4.3BSD
//! `sum` utility that GNU coreutils prints with `sum` and `cksum -a bsd`, and
//! FreeBSD and macOS with `cksum -o 1`. See `docs/sum-bsd.md`.

pub(crate) struct SumBsd {
    checksum: u16,
}

impl SumBsd {
    pub(crate) fn new() -> Self {
        Self { checksum: 0 }
    }
    /// For each byte, rotates the checksum right by one bit and adds the
    /// byte, keeping the low 16 bits. The state is the 16-bit checksum alone,
    /// so nothing can overflow and there is no length limit.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let mut checksum = self.checksum;
        for &byte in bytes {
            checksum = checksum.rotate_right(1).wrapping_add(u16::from(byte));
        }
        self.checksum = checksum;
    }
    pub(crate) fn finalize(self) -> u16 {
        self.checksum
    }
}

#[cfg(test)]
mod tests {
    use super::SumBsd;

    /// One step as GNU coreutils `src/sum.c` writes it, in `int` arithmetic:
    /// `(checksum >> 1) + ((checksum & 1) << 15)`, plus the byte, masked
    /// with `0xffff`.
    fn reference_step(checksum: u32, byte: u8) -> u32 {
        let rotated = (checksum >> 1) + ((checksum & 1) << 15);
        (rotated + u32::from(byte)) & 0xffff
    }

    #[test]
    fn every_state_and_byte_matches_the_reference_step() {
        for checksum in 0..=u16::MAX {
            for byte in [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
                let mut state = SumBsd { checksum };
                state.update(&[byte]);
                assert_eq!(
                    u32::from(state.finalize()),
                    reference_step(u32::from(checksum), byte),
                    "{checksum:#06x}, {byte:#04x}"
                );
            }
        }
    }

    #[test]
    fn chunked_updates_equal_one_update() {
        let input = (0..10_000_u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect::<Vec<_>>();
        let mut whole = SumBsd::new();
        whole.update(&input);
        let expected = whole.finalize();
        let mut reference = 0;
        for &byte in &input {
            reference = reference_step(reference, byte);
        }
        assert_eq!(u32::from(expected), reference);
        for chunk in [1, 2, 3, 15, 16, 17, 4096] {
            let mut state = SumBsd::new();
            for piece in input.chunks(chunk) {
                state.update(piece);
            }
            assert_eq!(state.finalize(), expected, "chunks of {chunk}");
        }
    }

    #[test]
    fn empty_input_is_zero_and_maximal_state_wraps() {
        assert_eq!(SumBsd::new().finalize(), 0);
        let mut state = SumBsd { checksum: 0xffff };
        state.update(&[0xff]);
        // 0xffff rotated is 0xffff; adding 0xff wraps to 0x00fe.
        assert_eq!(state.finalize(), 0x00fe);
    }
}
