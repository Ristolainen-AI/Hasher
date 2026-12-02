//! SHA-256 as specified in [NIST FIPS 180-4, August 2015](https://doi.org/10.6028/NIST.FIPS.180-4).
//! See the implementation guide at repository path `docs/sha256.md`.

use crate::UpdateError;

pub(crate) const BLOCK_LEN: usize = 64;
/// FIPS 180-4 section 5.3.3, shared with BLAKE2s and BLAKE3 in `iv32.rs`.
/// SHA-224's initial value lives in `sha224.rs`.
#[cfg(feature = "sha256")]
use crate::iv32::IV as INITIAL_STATE;

pub(crate) const ROUND_CONSTANTS: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// The accelerated back end exists only with the `simd` feature on AArch64.
// Without it, `Sha256` has no back-end field and `update` and `finalize`
// call the portable `compress` directly.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
use crate::simd::Sha2;

/// Whether an accelerated back end is compiled in and usable on this CPU.
#[cfg(all(feature = "simd", target_arch = "aarch64"))]
pub(crate) fn accelerated() -> bool {
    Sha2::detect().is_some()
}

/// No accelerated back end is compiled into this build.
#[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
pub(crate) fn accelerated() -> bool {
    false
}

pub(crate) struct Sha256 {
    state: [u32; 8],
    pending: [u8; BLOCK_LEN],
    pending_len: usize,
    bit_len: u64,
    /// The SHA-2 instructions, chosen once by `with_simd`; `None` runs the
    /// portable `compress`.
    #[cfg(all(feature = "simd", target_arch = "aarch64"))]
    sha2: Option<Sha2>,
}

impl Sha256 {
    #[cfg(feature = "sha256")]
    pub(crate) fn new() -> Self {
        Self::with_initial_state(INITIAL_STATE)
    }

    /// The SHA-256 core with a caller-supplied initial hash value, for SHA-224.
    pub(crate) fn with_initial_state(state: [u32; 8]) -> Self {
        Self {
            state,
            pending: [0; BLOCK_LEN],
            pending_len: 0,
            bit_len: 0,
            #[cfg(all(feature = "simd", target_arch = "aarch64"))]
            sha2: None,
        }
    }

    /// With `simd`, switches to the accelerated back end if one is compiled in
    /// and the CPU supports it; otherwise, and without `simd`, the state keeps
    /// the portable code. Call before any input.
    #[cfg(all(feature = "simd", target_arch = "aarch64"))]
    pub(crate) fn with_simd(mut self, simd: bool) -> Self {
        if simd {
            self.sha2 = Sha2::detect();
        }
        self
    }

    /// No accelerated back end is compiled in: the state keeps the portable code.
    #[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
    pub(crate) fn with_simd(self, _simd: bool) -> Self {
        self
    }

    /// Whether this state compresses with an accelerated back end.
    #[cfg(test)]
    pub(crate) fn is_accelerated(&self) -> bool {
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        return self.sha2.is_some();
        #[cfg(not(all(feature = "simd", target_arch = "aarch64")))]
        return false;
    }

    /// Compresses the full pending block.
    #[inline(always)]
    fn compress_pending(&mut self) {
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        if let Some(sha2) = self.sha2 {
            sha2.compress(&mut self.state, &self.pending);
            return;
        }
        compress(&mut self.state, &self.pending);
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) -> Result<(), UpdateError> {
        let added_bits = u64::try_from(bytes.len())
            .ok()
            .and_then(|len| len.checked_mul(8))
            .ok_or(UpdateError::InputTooLong)?;
        self.bit_len = self
            .bit_len
            .checked_add(added_bits)
            .ok_or(UpdateError::InputTooLong)?;

        if self.pending_len != 0 {
            let consumed = bytes.len().min(BLOCK_LEN - self.pending_len);
            self.pending[self.pending_len..self.pending_len + consumed]
                .copy_from_slice(&bytes[..consumed]);
            self.pending_len += consumed;
            if self.pending_len < BLOCK_LEN {
                return Ok(());
            }
            self.compress_pending();
            bytes = &bytes[consumed..];
        }

        // The accelerated back end takes every whole block in one call.
        #[cfg(all(feature = "simd", target_arch = "aarch64"))]
        if let Some(sha2) = self.sha2 {
            let (blocks, tail) = bytes.split_at(bytes.len() - bytes.len() % BLOCK_LEN);
            sha2.compress(&mut self.state, blocks);
            self.pending[..tail.len()].copy_from_slice(tail);
            self.pending_len = tail.len();
            return Ok(());
        }

        let mut blocks = bytes.chunks_exact(BLOCK_LEN);
        for block in &mut blocks {
            compress(
                &mut self.state,
                block.try_into().expect("one SHA-256 block"),
            );
        }
        let tail = blocks.remainder();
        self.pending[..tail.len()].copy_from_slice(tail);
        self.pending_len = tail.len();
        Ok(())
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        self.pending[self.pending_len] = 0x80;
        self.pending[self.pending_len + 1..].fill(0);
        if self.pending_len >= BLOCK_LEN - 8 {
            self.compress_pending();
            self.pending.fill(0);
        }
        self.pending[BLOCK_LEN - 8..].copy_from_slice(&self.bit_len.to_be_bytes());
        self.compress_pending();

        let mut digest = [0; 32];
        for (word, output) in self.state.into_iter().zip(digest.chunks_exact_mut(4)) {
            output.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
    let mut schedule = [0u32; 64];
    for (word, bytes) in schedule.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().expect("one SHA-256 word"));
    }
    for index in 16..64 {
        let recent = schedule[index - 2];
        let earlier = schedule[index - 15];
        let sigma1 = recent.rotate_right(17) ^ recent.rotate_right(19) ^ (recent >> 10);
        let sigma0 = earlier.rotate_right(7) ^ earlier.rotate_right(18) ^ (earlier >> 3);
        schedule[index] = sigma1
            .wrapping_add(schedule[index - 7])
            .wrapping_add(sigma0)
            .wrapping_add(schedule[index - 16]);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (word, constant) in schedule.into_iter().zip(ROUND_CONSTANTS) {
        let choose = (e & f) ^ (!e & g);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let temp1 = h
            .wrapping_add(sum1)
            .wrapping_add(choose)
            .wrapping_add(constant)
            .wrapping_add(word);
        let temp2 = sum0.wrapping_add(majority);
        [a, b, c, d, e, f, g, h] = [
            temp1.wrapping_add(temp2),
            a,
            b,
            c,
            d.wrapping_add(temp1),
            e,
            f,
            g,
        ];
    }
    for (state_word, working_word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *state_word = state_word.wrapping_add(working_word);
    }
}

#[cfg(all(test, feature = "sha256"))]
mod tests {
    use super::*;

    #[test]
    fn rejects_an_unrepresentable_length_without_updating_state() {
        let mut sha = Sha256::new();
        sha.bit_len = u64::MAX - 15;
        assert_eq!(sha.update(b"a"), Ok(()));
        assert_eq!(sha.bit_len, u64::MAX - 7);
        assert_eq!(sha.update(b"b"), Err(UpdateError::InputTooLong));
        assert_eq!(sha.bit_len, u64::MAX - 7);
        assert_eq!(sha.pending_len, 1);
        assert_eq!(&sha.pending[..2], &[b'a', 0]);
    }
}
