//! CRC-16/MODBUS, the CRC of Modbus RTU frames: generator 0x8005 taken
//! least significant bit first (reflected) from an all-ones register, with
//! no final XOR, with the parameters of the CRC RevEng catalogue. See
//! `docs/crc16-modbus.md`.
use crate::crc;

/// The catalogue's normal-form polynomial `0x8005` (`x^16 + x^15 + x^2 + 1`),
/// bit-reversed for the reflected (least significant bit first) register.
const POLYNOMIAL: u16 = 0x8005_u16.reverse_bits();

/// The byte table, generated at compile time from `POLYNOMIAL`.
static TABLE: crc::Table16 = crc::table16(POLYNOMIAL);

/// The CRC-16/MODBUS state: only the register. It has no accelerated back
/// end, so `Execution::simd` changes nothing.
pub(crate) struct Crc16Modbus {
    register: u16,
}

impl Crc16Modbus {
    pub(crate) fn new() -> Self {
        Self { register: 0xffff }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.register = crc::update16(self.register, &TABLE, bytes);
    }

    /// The register itself: the catalogue's XorOut is zero, and with
    /// `refin` and `refout` both true the reflected register is already the
    /// output.
    pub(crate) fn finalize(self) -> u16 {
        self.register
    }
}

#[cfg(test)]
mod tests {
    use super::{Crc16Modbus, POLYNOMIAL, TABLE};
    use crate::crc::{self, tests as helpers};

    fn bitwise(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update_reflected16(register as u16, POLYNOMIAL, bytes))
    }

    fn table(register: u64, bytes: &[u8]) -> u64 {
        u64::from(crc::update16(register as u16, &TABLE, bytes))
    }

    fn checksum(bytes: &[u8]) -> u16 {
        let mut state = Crc16Modbus::new();
        state.update(bytes);
        state.finalize()
    }

    #[test]
    fn reflected_polynomial_is_the_bit_reversed_normal_form() {
        // The constant of the reflected Modbus reference loop.
        assert_eq!(POLYNOMIAL, 0xa001);
    }

    #[test]
    fn catalogue_check_value_through_both_implementations() {
        assert_eq!(checksum(b"123456789"), 0x4b37);
        assert_eq!(bitwise(0xffff, b"123456789"), 0x4b37);
        assert_eq!(checksum(b""), 0xffff);
    }

    #[test]
    fn every_table_entry_equals_the_bitwise_computation() {
        for (index, &entry) in TABLE.iter().enumerate() {
            assert_eq!(u64::from(entry), bitwise(0, &[index as u8]), "T[{index}]");
        }
        // The entry for 0x80 is the reflected polynomial itself.
        assert_eq!(TABLE[0x80], POLYNOMIAL);
    }

    #[test]
    fn table_update_equals_the_bitwise_loop() {
        helpers::check_update(table, bitwise, &[0, 0xffff, 0x1234, 0x8001]);
    }

    /// The catalogue's residue is 0: a frame followed by its CRC, low byte
    /// first as Modbus RTU transmits it, leaves a zero register.
    #[test]
    fn frame_with_its_crc_low_byte_first_leaves_the_catalogue_residue() {
        for len in [0, 1, 2, 6, 100, 256] {
            let mut frame = helpers::random_bytes(len as u64 + 40, len);
            frame.extend_from_slice(&checksum(&frame).to_le_bytes());
            assert_eq!(checksum(&frame), 0, "{len}");
        }
    }

    #[test]
    fn reference_lengths_through_both_implementations() {
        let cases = helpers::reference_lengths(include_str!(
            "../../../tests/vectors/crc16-modbus/reference-lengths.tsv"
        ));
        assert_eq!(cases.len(), 4161);
        let input = helpers::pattern(4160);
        for (len, expected) in cases {
            assert_eq!(u64::from(checksum(&input[..len])), expected, "{len}");
            assert_eq!(bitwise(0xffff, &input[..len]), expected, "{len}");
        }
    }

    /// CRC-16/MODBUS and CRC-16/XMODEM share the 16-bit table type but not a
    /// value.
    #[cfg(feature = "crc16-xmodem")]
    #[test]
    fn differs_from_crc16_xmodem() {
        let mut xmodem = crate::crc16_xmodem::Crc16Xmodem::new();
        xmodem.update(b"123456789");
        assert_ne!(xmodem.finalize(), checksum(b"123456789"));
    }
}
