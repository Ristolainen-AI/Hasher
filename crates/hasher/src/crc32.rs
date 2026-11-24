//! CRC-32/ISO-HDLC (IEEE) as specified in ITU-T V.42. See `docs/crc32.md`.
const POLYNOMIAL: u32 = 0xedb88320;

pub(crate) struct Crc32(u32);

impl Crc32 {
    pub(crate) fn new() -> Self {
        Self(!0)
    }
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u32::from(byte);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(self.0 & 1);
                self.0 = (self.0 >> 1) ^ (POLYNOMIAL & mask);
            }
        }
    }
    pub(crate) fn finalize(self) -> u32 {
        !self.0
    }
}
