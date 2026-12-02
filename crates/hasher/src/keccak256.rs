//! Keccak-256 as defined by the Keccak SHA-3 submission (version 3, 2011):
//! Keccak[r = 1088, c = 512] with its multi-rate padding pad10*1 and the first
//! 256 bits of output. This is the pre-standard Keccak used by Ethereum, not
//! SHA3-256, which appends the domain bits `01` before the padding. See the
//! implementation guide at repository path `docs/keccak-256.md`.

use crate::keccak::Sponge;

/// The rate r = 1600 - c with capacity c = 512 bits, in bytes.
const RATE: usize = 136;

/// No suffix bits: only the first bit of pad10*1, packed least significant bit
/// first. When one byte of the block is free the padding byte is `0x81`.
const SUFFIX: u8 = 0x01;

pub(crate) struct Keccak256 {
    sponge: Sponge<RATE, SUFFIX>,
}

impl Keccak256 {
    pub(crate) fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// The sponge has no message-length limit, so the update cannot fail.
    pub(crate) fn update(&mut self, input: &[u8]) {
        self.sponge.absorb(input);
    }

    /// The first 32 bytes of the state after the last permutation.
    pub(crate) fn finalize(self) -> [u8; 32] {
        self.sponge.finalize()
    }
}
