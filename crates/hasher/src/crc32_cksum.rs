//! The POSIX `cksum` CRC (IEEE Std 1003.1, the `cksum` utility): the CRC with
//! generator 0x04C11DB7 taken most significant bit first from a zero register,
//! over the data followed by its length in bytes in as few octets as hold it,
//! least significant octet first, then complemented. See
//! `docs/crc32-cksum.md`.
use crate::{UpdateError, crc};

/// The generator polynomial without its `x^32` term, MSB-first (not reflected).
const POLYNOMIAL: u32 = 0x04c1_1db7;

/// The slicing-by-8 tables, generated at compile time from `POLYNOMIAL`.
static TABLES: crc::Tables32 = crc::tables32_msb(POLYNOMIAL);

pub(crate) struct Crc32Cksum {
    /// The register over the data so far, before the length octets.
    register: u32,
    /// The number of data bytes so far, appended to the data in `finalize`.
    length: u64,
}

impl Crc32Cksum {
    pub(crate) fn new() -> Self {
        Self {
            register: 0,
            length: 0,
        }
    }

    /// Feeds `bytes`. The length is part of the checksum, so an input of more
    /// than `u64::MAX` bytes is rejected, and the state is then unchanged.
    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        let length = u64::try_from(bytes.len())
            .ok()
            .and_then(|count| self.length.checked_add(count))
            .ok_or(UpdateError::InputTooLong)?;
        self.register = crc::update32_msb(self.register, &TABLES, bytes);
        self.length = length;
        Ok(())
    }

    /// Appends the length octets, then complements the register.
    pub(crate) fn finalize(self) -> u32 {
        let octets = self.length.to_le_bytes();
        let used = octets.len() - self.length.leading_zeros() as usize / 8;
        !crc::update32_msb(self.register, &TABLES, &octets[..used])
    }

    /// The register `bytes` leave from a zero register: the part of a block
    /// that does not depend on the register before it.
    pub(crate) fn partial(bytes: &[u8]) -> u32 {
        crc::update32_msb(0, &TABLES, bytes)
    }

    /// The factor `combine` takes for a block of `len` bytes.
    pub(crate) fn shift_factor(len: u64) -> u32 {
        crc::x_pow_8n_mod32_msb(len, POLYNOMIAL)
    }

    /// Advances the state past a block of `len` bytes whose `partial` is
    /// given, where `factor` is `shift_factor(len)`: the register as
    /// `update` would leave it, and the byte count. Rejected, with the state
    /// unchanged, if the count would pass `u64::MAX`.
    pub(crate) fn combine(
        &mut self,
        partial: u32,
        factor: u32,
        len: u64,
    ) -> Result<(), UpdateError> {
        let length = self
            .length
            .checked_add(len)
            .ok_or(UpdateError::InputTooLong)?;
        self.register = crc::mul_mod32_msb(self.register, factor, POLYNOMIAL) ^ partial;
        self.length = length;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Crc32Cksum, POLYNOMIAL, TABLES};
    use crate::UpdateError;
    use crate::crc::{self, tests as helpers};

    fn bitwise(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update_msb_first(register as u32, POLYNOMIAL, bytes))
    }

    fn tables(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update32_msb(register as u32, &TABLES, bytes))
    }

    /// The checksum by the definition, one bit at a time: the data, the
    /// length octets, the complement.
    fn reference(bytes: &[u8]) -> u32 {
        let mut register = crc::update_msb_first(0, POLYNOMIAL, bytes);
        let mut length = bytes.len() as u64;
        while length != 0 {
            register = crc::update_msb_first(register, POLYNOMIAL, &[length as u8]);
            length >>= 8;
        }
        !register
    }

    fn checksum(bytes: &[u8]) -> u32 {
        let mut state = Crc32Cksum::new();
        state.update(bytes).unwrap();
        state.finalize()
    }

    #[test]
    fn every_table_entry_equals_the_bitwise_computation() {
        for (zeros, table) in TABLES.iter().enumerate() {
            for (index, &entry) in table.iter().enumerate() {
                let mut block = vec![0; zeros + 1];
                block[0] = index as u8;
                assert_eq!(u64::from(entry), bitwise(0, &block), "T[{zeros}][{index}]");
            }
        }
    }

    #[test]
    fn table_update_equals_the_bitwise_loop() {
        helpers::check_update(tables, bitwise, &[0, !0 >> 32, 0x1234_5678, 0x8000_0001]);
    }

    #[test]
    fn mul_mod32_msb_is_commutative_and_distributive() {
        let values = helpers::random_bytes(9, 48);
        let words = values
            .chunks_exact(4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
            .collect::<Vec<_>>();
        let mul = |x, y| crc::mul_mod32_msb(x, y, POLYNOMIAL);
        for window in words.windows(3) {
            let [a, b, c] = window else { unreachable!() };
            assert_eq!(mul(*a, *b), mul(*b, *a));
            assert_eq!(mul(*a, b ^ c), mul(*a, *b) ^ mul(*a, *c));
        }
        // x * x^31 = x^32 = P without its x^32 term.
        assert_eq!(mul(2, 1 << 31), POLYNOMIAL);
    }

    #[test]
    fn combine_equals_sequential_update() {
        helpers::check_combine(
            tables,
            |a, b| u64::from(crc::mul_mod32_msb(a as u32, b as u32, POLYNOMIAL)),
            |n| u64::from(crc::x_pow_8n_mod32_msb(n, POLYNOMIAL)),
            1,
        );
        // `check_combine` masks its start registers to the bits at and below
        // `one`, which is a single bit here; check full-width registers too.
        for (index, len) in [0, 1, 7, 8, 9, 255, 4096].into_iter().enumerate() {
            let block = helpers::random_bytes(index as u64 + 700, len);
            for start in [1, 0x8000_0000, 0xdead_beef, !0] {
                let factor = crc::x_pow_8n_mod32_msb(len as u64, POLYNOMIAL);
                let shifted = crc::mul_mod32_msb(start, factor, POLYNOMIAL)
                    ^ crc::update32_msb(0, &TABLES, &block);
                assert_eq!(shifted, crc::update32_msb(start, &TABLES, &block), "{len}");
            }
        }
        let input = helpers::random_bytes(3, 5000);
        let whole = checksum(&input);
        for split in [0, 1, 7, 8, 9, 1000, 4999, 5000] {
            let (head, tail) = input.split_at(split);
            let mut state = Crc32Cksum::new();
            state.update(head).unwrap();
            let len = tail.len() as u64;
            state
                .combine(
                    Crc32Cksum::partial(tail),
                    Crc32Cksum::shift_factor(len),
                    len,
                )
                .unwrap();
            assert_eq!(state.length, 5000, "split {split}");
            assert_eq!(state.finalize(), whole, "split {split}");
        }
    }

    #[test]
    fn length_octets_follow_the_definition() {
        let input = helpers::random_bytes(11, 600);
        for len in [0, 1, 2, 8, 9, 255, 256, 257, 300, 511, 512, 600] {
            assert_eq!(checksum(&input[..len]), reference(&input[..len]), "{len}");
        }
        assert_eq!(checksum(b""), 0xffff_ffff);
        assert_eq!(checksum(b"123456789"), 0x377a_6011);
    }

    /// The byte count saturates at `u64::MAX` bytes: an update or a combine
    /// that would pass it is rejected and changes nothing. The length octets
    /// of a count that fills all eight are appended.
    #[test]
    fn the_byte_count_rejects_overflow() {
        let mut state = Crc32Cksum {
            register: 0x1234_5678,
            length: u64::MAX - 2,
        };
        assert_eq!(state.update(b"abc"), Err(UpdateError::InputTooLong));
        assert_eq!((state.register, state.length), (0x1234_5678, u64::MAX - 2));
        assert_eq!(state.combine(5, 7, 3), Err(UpdateError::InputTooLong));
        assert_eq!((state.register, state.length), (0x1234_5678, u64::MAX - 2));
        state.update(b"ab").unwrap();
        assert_eq!(state.length, u64::MAX);
        state.update(b"").unwrap();
        let register = state.register;
        let expected = !crc::update_msb_first(register, POLYNOMIAL, &[0xff; 8]);
        assert_eq!(state.finalize(), expected);
    }

    #[test]
    fn reference_lengths_through_both_implementations() {
        let cases = helpers::reference_lengths(include_str!(
            "../../../tests/vectors/crc32-cksum/reference-lengths.tsv"
        ));
        assert_eq!(cases.len(), 4161);
        let input = helpers::pattern(4160);
        for (len, expected) in cases {
            assert_eq!(u64::from(checksum(&input[..len])), expected, "{len}");
            assert_eq!(u64::from(reference(&input[..len])), expected, "{len}");
        }
    }
}
