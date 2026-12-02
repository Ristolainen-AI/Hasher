//! CRC-16/XMODEM, the MSB-first form of the ITU-T V.41 CRC: generator 0x1021
//! taken most significant bit first from a zero register, with no final XOR,
//! with the parameters of the CRC RevEng catalogue. See
//! `docs/crc16-xmodem.md`.
use crate::crc;

/// The generator polynomial without its `x^16` term, MSB-first (not
/// reflected): `x^16 + x^12 + x^5 + 1`.
const POLYNOMIAL: u16 = 0x1021;

/// The byte table, generated at compile time from `POLYNOMIAL`.
static TABLE: crc::Table16 = crc::table16_msb(POLYNOMIAL);

/// The CRC-16/XMODEM state: only the register. It has no accelerated back
/// end, so `Execution::simd` changes nothing.
pub(crate) struct Crc16Xmodem {
    register: u16,
}

impl Crc16Xmodem {
    pub(crate) fn new() -> Self {
        Self { register: 0 }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.register = crc::update16_msb(self.register, &TABLE, bytes);
    }

    /// The register itself: the catalogue's XorOut is zero.
    pub(crate) fn finalize(self) -> u16 {
        self.register
    }
}

#[cfg(test)]
mod tests {
    use super::{Crc16Xmodem, POLYNOMIAL, TABLE};
    use crate::crc::{self, tests as helpers};

    fn bitwise(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update_msb_first16(register as u16, POLYNOMIAL, bytes))
    }

    fn table(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update16_msb(register as u16, &TABLE, bytes))
    }

    fn checksum(bytes: &[u8]) -> u16 {
        let mut state = Crc16Xmodem::new();
        state.update(bytes);
        state.finalize()
    }

    #[test]
    fn catalogue_check_value_through_both_implementations() {
        assert_eq!(checksum(b"123456789"), 0x31c3);
        assert_eq!(bitwise(0, b"123456789"), 0x31c3);
        assert_eq!(checksum(b""), 0);
    }

    #[test]
    fn every_table_entry_equals_the_bitwise_computation() {
        for (index, &entry) in TABLE.iter().enumerate() {
            assert_eq!(u64::from(entry), bitwise(0, &[index as u8]), "T[{index}]");
        }
        // The entry for 0x01 is the polynomial itself.
        assert_eq!(TABLE[1], POLYNOMIAL);
    }

    #[test]
    fn table_update_equals_the_bitwise_loop() {
        helpers::check_update(table, bitwise, &[0, 0xffff, 0x1234, 0x8001]);
    }

    /// The catalogue's residue is 0: a message followed by its CRC, high byte
    /// first, leaves a zero register.
    #[test]
    fn codeword_leaves_the_catalogue_residue() {
        for len in [0, 1, 2, 9, 100, 1000] {
            let mut codeword = helpers::random_bytes(len as u64 + 40, len);
            codeword.extend_from_slice(&checksum(&codeword).to_be_bytes());
            assert_eq!(checksum(&codeword), 0, "{len}");
        }
    }

    #[test]
    fn reference_lengths_through_both_implementations() {
        let cases = helpers::reference_lengths(include_str!(
            "../../../tests/vectors/crc16-xmodem/reference-lengths.tsv"
        ));
        assert_eq!(cases.len(), 4161);
        let input = helpers::pattern(4160);
        for (len, expected) in cases {
            assert_eq!(u64::from(checksum(&input[..len])), expected, "{len}");
            assert_eq!(bitwise(0, &input[..len]), expected, "{len}");
        }
    }
}
