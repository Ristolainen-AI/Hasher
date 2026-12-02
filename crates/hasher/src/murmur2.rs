//! MurmurHash2 as Austin Appleby's public-domain reference implementation
//! defines it: the 32-bit function `MurmurHash2(key, len, seed)` in
//! `MurmurHash2.cpp` of the SMHasher repository. There is no other
//! specification; the constants and steps below are those of that function.
//! It is not MurmurHash2A, MurmurHash64A or MurmurHash64B, which are other
//! functions of the same file. See the implementation guide at repository
//! path `docs/murmur2.md`.
//!
//! The first step is `h = seed ^ len`, so nothing can be mixed before the
//! total length is known: the input is buffered whole (`buffered.rs`, at
//! most [`INPUT_MAX`] = 2^31 - 1 bytes) and hashed in `finalize`.

use crate::UpdateError;
use crate::buffered::Buffered;

/// The multiplier `m` of the reference.
const M: u32 = 0x5bd1_e995;

/// The shift `r` of the reference.
const R: u32 = 24;

/// The most bytes `Murmur2` accepts: 2^31 - 1, `i32::MAX`. The reference
/// `MurmurHash2(const void *key, int len, uint32_t seed)` takes the length
/// as a signed 32-bit `int` and mixes it in as 32 bits (`h = seed ^ len`),
/// so a longer input is outside the reference's domain. On a 32-bit target
/// this is also the most a `Vec` can hold.
pub(crate) const INPUT_MAX: u64 = i32::MAX as u64;

/// The MurmurHash2 state: the seed and the whole input.
pub(crate) struct Murmur2 {
    seed: u32,
    input: Buffered,
}

impl Murmur2 {
    /// The state for `MurmurHash2(key, len, seed)`.
    pub(crate) fn new(seed: u32) -> Self {
        Self {
            seed,
            input: Buffered::new(),
        }
    }

    /// Appends to the buffered input. Fails, leaving the state unchanged,
    /// with [`UpdateError::InputTooLong`] once the input would exceed
    /// [`INPUT_MAX`] (2^31 - 1 bytes), and with [`UpdateError::OutOfMemory`]
    /// when its memory cannot be allocated.
    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        self.input.update(bytes, INPUT_MAX)
    }

    /// The 32-bit result. The reference returns it as an integer; `lib.rs`
    /// writes it little-endian, as for MurmurHash3 x86_32.
    pub(crate) fn finalize(self) -> u32 {
        murmur2(self.input.as_slice(), self.seed)
    }
}

/// `MurmurHash2(key, len, seed)` over the whole input.
fn murmur2(key: &[u8], seed: u32) -> u32 {
    // The reference's `int len`. The buffer holds at most 2^31 - 1 bytes, so
    // the length is a non-negative `int` and fits a `u32` unchanged.
    let len = u32::try_from(key.len()).expect("the buffer holds at most 2^31 - 1 bytes");
    let mut h = seed ^ len;
    let mut blocks = key.chunks_exact(4);
    for block in &mut blocks {
        // The reference reads the block in native byte order; reading it
        // little-endian gives the x86 result on every platform.
        let mut k = u32::from_le_bytes(block.try_into().expect("a 4-byte block"));
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M);
        h ^= k;
    }
    // The `switch` over the 1 to 3 tail bytes: byte `i` is XORed in at bit
    // `8 i`, then one multiplication.
    let tail = blocks.remainder();
    if !tail.is_empty() {
        for (index, &byte) in tail.iter().enumerate() {
            h ^= u32::from(byte) << (8 * index);
        }
        h = h.wrapping_mul(M);
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limit is the reference's `int len`: 2^31 - 1, so every accepted
    /// length is a non-negative `int` and fits the `u32` of `seed ^ len`.
    #[test]
    fn murmur2_input_max_is_the_largest_int() {
        assert_eq!(INPUT_MAX, 2_147_483_647);
        assert_eq!(INPUT_MAX, (1 << 31) - 1);
        assert!(u32::try_from(INPUT_MAX).is_ok());
        // Within what a `Vec` can hold on every target, 32-bit included.
        assert_eq!(crate::buffered::effective_limit(INPUT_MAX), INPUT_MAX);
    }

    /// The final mix alone, as the reference applies it to `h`.
    fn final_mix(mut h: u32) -> u32 {
        h ^= h >> 13;
        h = h.wrapping_mul(M);
        h ^= h >> 15;
        h
    }

    /// With no input, `h` is the seed XOR the length 0, then the final mix.
    #[test]
    fn murmur2_empty_input_is_the_final_mix_of_the_seed() {
        for seed in [0, 1, 0x9747_b28c, u32::MAX] {
            assert_eq!(murmur2(b"", seed), final_mix(seed), "seed {seed:#x}");
        }
        assert_eq!(murmur2(b"", 0), 0);
    }

    /// One tail byte: `h = (seed ^ 1) ^ byte`, times `m`, then the final mix.
    #[test]
    fn murmur2_one_tail_byte_follows_the_reference_switch() {
        let expected = final_mix(((7 ^ 1) ^ 0xab_u32).wrapping_mul(M));
        assert_eq!(murmur2(&[0xab], 7), expected);
    }

    /// One block: `k` is mixed and `h = (seed ^ 4) * m ^ k`, with no tail step.
    #[test]
    fn murmur2_one_block_is_read_little_endian() {
        let mut k = 0x0403_0201_u32.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        let expected = final_mix((5 ^ 4_u32).wrapping_mul(M) ^ k);
        assert_eq!(murmur2(&[1, 2, 3, 4], 5), expected);
    }

    /// The state buffers every update and hashes the whole input once.
    #[test]
    fn murmur2_state_hashes_the_concatenated_updates() {
        let mut state = Murmur2::new(42);
        for piece in [&b"a-little"[..], b"", b"-bit-", b"long-string"] {
            state.update(piece).unwrap();
        }
        assert_eq!(state.finalize(), murmur2(b"a-little-bit-long-string", 42));
    }
}
