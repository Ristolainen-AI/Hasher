//! QuickXorHash, the OneDrive and SharePoint file hash, as Microsoft's
//! "QuickXorHash Algorithm" code snippet defines it with its C# reference
//! `QuickXorHash : HashAlgorithm`: a 160-bit circular register into which
//! input byte `k` is XORed at bit position `11 k mod 160` (`Shift = 11`,
//! `WidthInBits = 160`), and the total length in bytes, as a 64-bit
//! little-endian value, XORed into the last 8 of the 20 result bytes. See the
//! implementation guide at repository path `docs/quickxorhash.md`.
//!
//! The reference keeps the register in three 64-bit cells, the last holding
//! only 32 bits, and returns them little-endian (8, 8 and 4 bytes), so result
//! byte `q` holds register bits `8 q` to `8 q + 7`. A byte at position `p`
//! sets bits `p` to `p + 7`, wrapping from bit 159 to bit 0; the reference
//! splits such a byte across two cells, and the wrap from the 32-bit last
//! cell goes to the first.
//!
//! The positions repeat every 160 bytes, and XOR is associative, so bytes 160
//! apart land on the same bits: the reference XORs them together first, and
//! so does this state, which keeps the XOR of the input bytes at each of the
//! 160 phases and places the 160 sums in the register in `finalize`.

use crate::UpdateError;

/// The register width in bits, `WidthInBits`, and the period of the bit
/// positions in bytes.
const WIDTH: usize = 160;

/// The bit position advance per byte, `Shift`.
const SHIFT: usize = 11;

/// The result length in bytes.
const OUTPUT_LEN: usize = WIDTH / 8;

/// The QuickXorHash state.
pub(crate) struct QuickXorHash {
    /// The XOR of the input bytes whose index is congruent to each phase
    /// modulo 160.
    phases: [u8; WIDTH],
    /// The phase of the next input byte, the length modulo 160.
    phase: usize,
    /// The total length in bytes, `_lengthSoFar`.
    total_len: u64,
}

impl QuickXorHash {
    pub(crate) fn new() -> Self {
        Self {
            phases: [0; WIDTH],
            phase: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) -> Result<(), UpdateError> {
        let added = u64::try_from(bytes.len()).map_err(|_| UpdateError::InputTooLong)?;
        self.total_len = self
            .total_len
            .checked_add(added)
            .ok_or(UpdateError::InputTooLong)?;

        if self.phase != 0 {
            let take = bytes.len().min(WIDTH - self.phase);
            for (sum, &byte) in self.phases[self.phase..].iter_mut().zip(&bytes[..take]) {
                *sum ^= byte;
            }
            self.phase = (self.phase + take) % WIDTH;
            bytes = &bytes[take..];
        }
        let mut rounds = bytes.chunks_exact(WIDTH);
        for round in &mut rounds {
            for (sum, &byte) in self.phases.iter_mut().zip(round) {
                *sum ^= byte;
            }
        }
        let tail = rounds.remainder();
        for (sum, &byte) in self.phases.iter_mut().zip(tail) {
            *sum ^= byte;
        }
        if !tail.is_empty() {
            self.phase = tail.len();
        }
        Ok(())
    }

    /// The 20 result bytes in the order the reference returns them.
    pub(crate) fn finalize(self) -> [u8; OUTPUT_LEN] {
        let mut out = [0; OUTPUT_LEN];
        for (phase, &sum) in self.phases.iter().enumerate() {
            let position = SHIFT * phase % WIDTH;
            let (index, offset) = (position / 8, position % 8);
            out[index] ^= sum << offset;
            if offset != 0 {
                out[(index + 1) % OUTPUT_LEN] ^= sum >> (8 - offset);
            }
        }
        // "XOR the file length with the least significant bits": the last 8
        // bytes, little-endian.
        for (byte, length) in out[OUTPUT_LEN - 8..]
            .iter_mut()
            .zip(self.total_len.to_le_bytes())
        {
            *byte ^= length;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference's `HashCore` and `HashFinal`, transcribed with its three
    /// cells, its per-call shift and its split of a byte across two cells:
    /// the form the phase sums are checked against.
    struct Reference {
        data: [u64; 3],
        shift_so_far: usize,
        length_so_far: u64,
    }

    impl Reference {
        fn new() -> Self {
            Self {
                data: [0; 3],
                shift_so_far: 0,
                length_so_far: 0,
            }
        }

        fn hash_core(&mut self, array: &[u8]) {
            let cb_size = array.len();
            let mut vector_array_index = self.shift_so_far / 64;
            let mut vector_offset = self.shift_so_far % 64;
            for i in 0..cb_size.min(WIDTH) {
                let is_last_cell = vector_array_index == self.data.len() - 1;
                let bits_in_vector_cell = if is_last_cell { 32 } else { 64 };
                if vector_offset <= bits_in_vector_cell - 8 {
                    for &byte in array[i..].iter().step_by(WIDTH) {
                        self.data[vector_array_index] ^= u64::from(byte) << vector_offset;
                    }
                } else {
                    let index2 = if is_last_cell {
                        0
                    } else {
                        vector_array_index + 1
                    };
                    let low = bits_in_vector_cell - vector_offset;
                    let mut xored = 0u8;
                    for &byte in array[i..].iter().step_by(WIDTH) {
                        xored ^= byte;
                    }
                    self.data[vector_array_index] ^= u64::from(xored) << vector_offset;
                    self.data[index2] ^= u64::from(xored) >> low;
                }
                vector_offset += SHIFT;
                while vector_offset >= bits_in_vector_cell {
                    vector_array_index = if is_last_cell {
                        0
                    } else {
                        vector_array_index + 1
                    };
                    vector_offset -= bits_in_vector_cell;
                }
            }
            self.shift_so_far = (self.shift_so_far + SHIFT * (cb_size % WIDTH)) % WIDTH;
            self.length_so_far += cb_size as u64;
        }

        fn hash_final(&self) -> [u8; OUTPUT_LEN] {
            let mut rgb = [0; OUTPUT_LEN];
            rgb[..8].copy_from_slice(&self.data[0].to_le_bytes());
            rgb[8..16].copy_from_slice(&self.data[1].to_le_bytes());
            rgb[16..].copy_from_slice(&self.data[2].to_le_bytes()[..4]);
            for (i, byte) in self.length_so_far.to_le_bytes().into_iter().enumerate() {
                rgb[OUTPUT_LEN - 8 + i] ^= byte;
            }
            rgb
        }
    }

    #[test]
    fn quickxorhash_phase_sums_match_the_reference_cells() {
        let input = (0..700u32)
            .map(|i| (i * 167 + 13) as u8)
            .collect::<Vec<_>>();
        for len in [
            0, 1, 2, 5, 6, 7, 8, 12, 159, 160, 161, 319, 320, 321, 480, 641, 700,
        ] {
            let message = &input[..len];
            let mut reference = Reference::new();
            reference.hash_core(message);
            let expected = reference.hash_final();
            for split in 0..=len {
                let mut reference = Reference::new();
                reference.hash_core(&message[..split]);
                reference.hash_core(&message[split..]);
                assert_eq!(reference.hash_final(), expected, "reference, split {split}");
                let mut state = QuickXorHash::new();
                state.update(&message[..split]).unwrap();
                state.update(&message[split..]).unwrap();
                assert_eq!(state.finalize(), expected, "length {len}, split {split}");
            }
            let mut state = QuickXorHash::new();
            for byte in message.chunks(1) {
                state.update(byte).unwrap();
            }
            assert_eq!(state.finalize(), expected, "length {len}, bytes");
        }
    }

    /// Every single set bit lands where the 160-bit rotation puts it,
    /// including the bytes that wrap from bit 159 to bit 0.
    #[test]
    fn quickxorhash_each_byte_position_wraps_at_160_bits() {
        for index in 0..WIDTH {
            let mut message = vec![0u8; WIDTH];
            message[index] = 0xff;
            let mut state = QuickXorHash::new();
            state.update(&message).unwrap();
            let mut out = state.finalize();
            out[OUTPUT_LEN - 8] ^= WIDTH as u8;
            let position = SHIFT * index % WIDTH;
            let mut expected = [0u8; OUTPUT_LEN];
            for bit in position..position + 8 {
                let bit = bit % WIDTH;
                expected[bit / 8] |= 1 << (bit % 8);
            }
            assert_eq!(out, expected, "byte {index}");
        }
    }

    #[test]
    fn quickxorhash_length_counter_overflow_is_an_error() {
        let mut state = QuickXorHash::new();
        state.total_len = u64::MAX;
        assert_eq!(state.update(b"x"), Err(UpdateError::InputTooLong));
        assert_eq!(state.update(b""), Ok(()));
    }
}
